package seatproxy

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

const redactedMarker = "[REDACTED_BY_CURATOR_PROXY]"

type replacePair struct {
	from []byte
	to   []byte
}

// scrubHeaders removes any occurrence of real host-RAM secrets from response
// headers before returning them to the seat.
func scrubHeaders(h http.Header, secrets []string) bool {
	return rewriteHeaders(h, secretPairs(secrets))
}

func secretPairs(secrets []string) []replacePair {
	var pairs []replacePair
	for _, s := range secrets {
		if len(s) >= 8 {
			pairs = append(pairs, replacePair{from: []byte(s), to: []byte(redactedMarker)})
		}
	}
	return pairs
}

// rewriteHeaders applies all ordered byte replacements to header values.
func rewriteHeaders(h http.Header, pairs []replacePair) bool {
	if len(pairs) == 0 || len(h) == 0 {
		return false
	}
	changed := false
	for k, vals := range h {
		for i, v := range vals {
			nv := v
			for _, pair := range pairs {
				fromStr := string(pair.from)
				if fromStr != "" && strings.Contains(nv, fromStr) {
					nv = strings.ReplaceAll(nv, fromStr, string(pair.to))
					changed = true
				}
			}
			vals[i] = nv
		}
		h[k] = vals
	}
	return changed
}

// scrubString removes all occurrences of real secrets from diagnostic strings
// (e.g., transport errors emitted to sanitized audit logs).
func scrubString(s string, secrets []string) string {
	out := s
	for _, sec := range secrets {
		if len(sec) >= 8 && strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, redactedMarker)
		}
	}
	return out
}

// scrubBytes replaces all occurrences of secrets in data with redactedMarker.
func scrubBytes(data []byte, secrets []string) ([]byte, bool) {
	return rewriteBytes(data, secretPairs(secrets))
}

// rewriteBytes applies all ordered byte replacements to data.
func rewriteBytes(data []byte, pairs []replacePair) ([]byte, bool) {
	if len(data) == 0 || len(pairs) == 0 {
		return data, false
	}
	out := data
	changed := false
	for _, pair := range pairs {
		if len(pair.from) == 0 {
			continue
		}
		if bytes.Contains(out, pair.from) {
			out = bytes.ReplaceAll(out, pair.from, pair.to)
			changed = true
		}
	}
	return out, changed
}

// streamReplacer wraps an upstream response body and applies ordered byte
// replacements on the fly with prefix-match tail holdback:
//   - Guarantees zero secret/ID leakage even when a target string is split
//     across arbitrary 1-byte read chunks.
//   - Adds zero streaming latency for SSE/chunked data that does not end with a
//     prefix of any replacement target.
type streamReplacer struct {
	src   io.ReadCloser
	pairs []replacePair
	buf   []byte
	ready []byte
	eof   bool
}

func newSecretScrubReader(src io.ReadCloser, secrets []string) io.ReadCloser {
	return newStreamReplacer(src, secretPairs(secrets))
}

func newStreamReplacer(src io.ReadCloser, pairs []replacePair) io.ReadCloser {
	var active []replacePair
	for _, p := range pairs {
		if len(p.from) >= 8 {
			active = append(active, p)
		}
	}
	if len(active) == 0 {
		return src
	}
	return &streamReplacer{
		src:   src,
		pairs: active,
	}
}

func (r *streamReplacer) Read(p []byte) (int, error) {
	for len(r.ready) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		tmp := make([]byte, max(len(p), 4096))
		n, err := r.src.Read(tmp)
		if n > 0 {
			r.buf = append(r.buf, tmp[:n]...)
			for _, pair := range r.pairs {
				if bytes.Contains(r.buf, pair.from) {
					r.buf = bytes.ReplaceAll(r.buf, pair.from, pair.to)
				}
			}
			if err == io.EOF {
				r.ready = append(r.ready, r.buf...)
				r.buf = nil
				r.eof = true
			} else {
				hold := longestPairPrefixSuffix(r.buf, r.pairs)
				emitLen := len(r.buf) - hold
				if emitLen > 0 {
					r.ready = append(r.ready, r.buf[:emitLen]...)
					remaining := make([]byte, hold)
					copy(remaining, r.buf[emitLen:])
					r.buf = remaining
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				if len(r.buf) > 0 {
					r.ready = append(r.ready, r.buf...)
					r.buf = nil
				}
				r.eof = true
				if len(r.ready) == 0 {
					return 0, io.EOF
				}
				break
			}
			// Non-EOF read error: flush any safe bytes then surface error.
			if len(r.ready) > 0 {
				copied := copy(p, r.ready)
				r.ready = r.ready[copied:]
				return copied, nil
			}
			return 0, err
		}
	}
	copied := copy(p, r.ready)
	r.ready = r.ready[copied:]
	return copied, nil
}

func (r *streamReplacer) Close() error {
	return r.src.Close()
}

// longestPairPrefixSuffix returns the length of the longest non-empty suffix of
// buf that equals a proper prefix of any pair.from.
func longestPairPrefixSuffix(buf []byte, pairs []replacePair) int {
	best := 0
	for _, pair := range pairs {
		limit := min(len(buf), len(pair.from)-1)
		for k := limit; k > best; k-- {
			if bytes.Equal(buf[len(buf)-k:], pair.from[:k]) {
				best = k
				break
			}
		}
	}
	return best
}
