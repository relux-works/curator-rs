// Package agentapi provides the standard agentquery-backed Agent-Facing API
// shared by haligward, curator, and haligward-configurator.
package agentapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/agentquery"
)

// ParseFormat maps CLI --format values to agentquery OutputMode.
func ParseFormat(raw string) (agentquery.OutputMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "compact", "llm":
		return agentquery.LLMReadable, nil
	case "json":
		return agentquery.HumanReadable, nil
	default:
		return agentquery.HumanReadable, fmt.Errorf("invalid format %q: expected compact or json", raw)
	}
}

// ExecuteQuery parses and executes read-only agentquery DSL statements.
func ExecuteQuery(s *agentquery.Schema[map[string]any], dsl string, mode agentquery.OutputMode) ([]byte, error) {
	q, err := s.Parse(dsl)
	if err != nil {
		return nil, err
	}
	for _, stmt := range q.Statements {
		if s.IsMutation(stmt.Operation) {
			return nil, fmt.Errorf("q is read-only; %q is a mutation (use m)", stmt.Operation)
		}
	}
	if mode == agentquery.LLMReadable {
		return s.QueryJSONASTWithMode(q, mode)
	}
	res, err := s.QueryAST(q)
	if err != nil {
		return nil, err
	}
	return marshalPrettyJSON(res)
}

// ExecuteMutation parses and executes guarded agentquery mutation statements.
// usageErr is returned for CLI/guard refusals (read-only op in m, missing --confirm).
// ok is false when any executed MutationResult returned Ok=false.
func ExecuteMutation(s *agentquery.Schema[map[string]any], dsl string, mode agentquery.OutputMode, dryRun, confirm bool) (out []byte, ok bool, usageErr error, err error) {
	q, err := s.Parse(dsl)
	if err != nil {
		return nil, false, err, nil
	}
	for i := range q.Statements {
		stmt := &q.Statements[i]
		if !s.IsMutation(stmt.Operation) {
			return nil, false, fmt.Errorf("m accepts mutations only; %q is a read operation (use q)", stmt.Operation), nil
		}
		if s.IsMutationDestructive(stmt.Operation) && !confirm && !dryRun {
			return nil, false, fmt.Errorf("%q is destructive; pass --confirm to apply or --dry-run to preview", stmt.Operation), nil
		}
		if dryRun {
			stmt.Args = append(stmt.Args, agentquery.Arg{Key: "dry_run", Value: "true"})
		}
	}
	result, err := s.QueryAST(q)
	if err != nil {
		return nil, false, nil, err
	}
	ok = mutationOK(result)
	if mode == agentquery.LLMReadable {
		out, err = compactResult(q, result)
	} else {
		out, err = marshalPrettyJSON(result)
	}
	return out, ok, nil, err
}

// RenderGuide renders progressive agent playbooks via agentquery's built-in guide().
func RenderGuide(s *agentquery.Schema[map[string]any], title, overview, topic string, mode agentquery.OutputMode) ([]byte, error) {
	q := &agentquery.Query{
		Statements: []agentquery.Statement{{Operation: "guide"}},
	}
	if topic != "" {
		q.Statements[0].Args = []agentquery.Arg{{Key: "topic", Value: topic}}
	}
	v, err := s.QueryAST(q)
	if err != nil {
		return nil, err
	}
	if errMap, isErr := v.(map[string]any); isErr {
		if _, hasErr := errMap["error"]; hasErr {
			b, _ := marshalPrettyJSON(errMap)
			return nil, fmt.Errorf("%s", string(b))
		}
	}
	if mode == agentquery.HumanReadable {
		return marshalPrettyJSON(v)
	}
	if topic != "" {
		g, ok := v.(agentquery.GuideTopic)
		if !ok {
			return nil, fmt.Errorf("unexpected guide topic payload")
		}
		return []byte(agentquery.RenderGuideMarkdown(title, overview, []agentquery.GuideTopic{g})), nil
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unexpected guide payload")
	}
	raw, _ := json.Marshal(obj["topics"])
	var topics []agentquery.GuideTopic
	if err := json.Unmarshal(raw, &topics); err != nil {
		return nil, err
	}
	return []byte(agentquery.RenderGuideMarkdown(title, overview, topics)), nil
}

func mutationOK(v any) bool {
	switch x := v.(type) {
	case agentquery.MutationResult:
		return x.Ok
	case *agentquery.MutationResult:
		return x != nil && x.Ok
	case map[string]any:
		if ok, yes := x["ok"].(bool); yes {
			return ok
		}
		if _, hasErr := x["error"]; hasErr {
			return false
		}
		return true
	case []any:
		for _, item := range x {
			if !mutationOK(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func compactResult(q *agentquery.Query, result any) ([]byte, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(b, &decoded); err != nil {
		return nil, err
	}
	if len(q.Statements) == 1 {
		return agentquery.FormatCompact(decoded, nil)
	}
	rows, ok := decoded.([]any)
	if !ok {
		return agentquery.FormatCompact(decoded, nil)
	}
	var out bytes.Buffer
	for i, row := range rows {
		if i > 0 {
			out.WriteByte('\n')
		}
		part, err := agentquery.FormatCompact(row, nil)
		if err != nil {
			return nil, err
		}
		out.Write(bytes.TrimRight(part, "\n"))
		out.WriteByte('\n')
	}
	return out.Bytes(), nil
}

func projectRows(ctx agentquery.OperationContext[map[string]any], rows []map[string]any, defaultCols []string) []map[string]any {
	if len(ctx.Statement.Fields) > 0 && ctx.Selector != nil {
		out := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			out = append(out, ctx.Selector.Apply(r))
		}
		return out
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		m := make(map[string]any, len(defaultCols))
		for _, col := range defaultCols {
			m[col] = r[col]
		}
		out = append(out, m)
	}
	return out
}

func argVal(args []agentquery.Arg, key string) (string, bool) {
	for _, a := range args {
		if a.Key == key {
			return a.Value, true
		}
	}
	return "", false
}

func argOrPos(args []agentquery.Arg, key string, posIdx int) (string, bool) {
	if v, ok := argVal(args, key); ok {
		return v, true
	}
	idx := 0
	for _, a := range args {
		if a.Key == "" {
			if idx == posIdx {
				return a.Value, true
			}
			idx++
		}
	}
	return "", false
}

func parseBool(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "true" || s == "1" || s == "yes"
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
