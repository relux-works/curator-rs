package environments

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/conformancecoverage"
	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextmaterialize"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/hashing"
)

type vectorPrecedence struct {
	Winner    string `json:"winner"`
	Placement string `json:"placement"`
}

type environmentsHeaderCase struct {
	Name          string           `json:"name"`
	Lock          vectorLock       `json:"lock"`
	LockSHA256    string           `json:"lock_sha256"`
	Precedence    vectorPrecedence `json:"precedence"`
	EmittedOrder  []string         `json:"emitted_order"`
	ExpectedBytes string           `json:"expected_bytes"`
	LineCount     int              `json:"line_count"`
	SHA256        string           `json:"sha256"`
}

type environmentsMaterializationCase struct {
	Name          string                              `json:"name"`
	Surface       string                              `json:"surface"`
	Form          string                              `json:"form"`
	Environment   string                              `json:"environment"`
	Lock          vectorLock                          `json:"lock"`
	LockSHA256    string                              `json:"lock_sha256"`
	Precedence    vectorPrecedence                    `json:"precedence"`
	Packages      map[string]materializationPackage   `json:"packages"`
	MCPServers    map[string]materializationMCPServer `json:"mcp_servers"`
	MCPSet        []string                            `json:"mcp_set"`
	EnvNames      []string                            `json:"env_names"`
	EmittedOrder  []string                            `json:"emitted_order"`
	FileWritten   bool                                `json:"file_written"`
	SurfaceSHA256 string                              `json:"surface_sha256"`
	Files         []materializationFile               `json:"files"`
	MachinePolicy *materializationPolicy              `json:"machine_policy"`
	Admitted      []vectorModuleRef                   `json:"admitted"`
	Dropped       []vectorModuleRef                   `json:"dropped"`
	Warnings      []vectorWarning                     `json:"warnings"`
	Error         string                              `json:"error"`
	ErrorPackage  string                              `json:"error_package"`
	ErrorModule   string                              `json:"error_module"`
}

type materializationPackage struct {
	HasContext bool                    `json:"has_context"`
	Modules    []materializationModule `json:"modules"`
}

type materializationModule struct {
	Path         string   `json:"path"`
	Class        string   `json:"class"`
	Environments []string `json:"environments"`
	Content      string   `json:"content"`
}

type materializationMCPServer struct {
	Transport    string   `json:"transport"`
	Command      string   `json:"command"`
	Args         []string `json:"args"`
	URL          string   `json:"url"`
	EnvNames     []string `json:"env_names"`
	Environments []string `json:"environments"`
}

type materializationFile struct {
	Path     string `json:"path"`
	Bytes    int    `json:"bytes"`
	Expected string `json:"expected"`
	SHA256   string `json:"sha256"`
}

type materializationPolicy struct {
	TransitiveSystemModules string                  `json:"transitive_system_modules"`
	SystemModuleWaivers     []materializationWaiver `json:"system_module_waivers"`
}

type materializationWaiver struct {
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

type environmentsVector struct {
	HeaderTypeLine       string                            `json:"header_type_line"`
	HeaderCases          []environmentsHeaderCase          `json:"header_cases"`
	MaterializationCases []environmentsMaterializationCase `json:"materialization_cases"`
}

// vectorModuleRef is one admitted or dropped system module of a
// materialization case, by package and manifest path.
type vectorModuleRef struct {
	Package string `json:"package"`
	Path    string `json:"path"`
}

// vectorWarning is one expected drop warning of a materialization case.
type vectorWarning struct {
	Diagnostic string `json:"diagnostic"`
	Package    string `json:"package"`
	Path       string `json:"path"`
}

func loadEnvironmentsVector(t *testing.T) (string, environmentsVector) {
	t.Helper()
	root := suiteRoot(t)
	vectorPath := rootPath(t, root, "vectors/environments.json")
	payload := requireFamily(t, root, "vectors/environments.json")
	var vector environmentsVector
	if err := json.Unmarshal(payload, &vector); err != nil {
		t.Fatalf("decoding %s: %v", vectorPath, err)
	}
	if vector.HeaderTypeLine != contextmaterialize.HeaderTypeLine {
		t.Fatalf("conformance root %s serves this package but publishes header type line %q, not %q\n"+
			"\tvectors/environments.json is declared for internal/interop/environments in .github/ci/root-artifacts.tsv;\n"+
			"\ta root that publishes the family at another revision is a candidate this module cannot bind, not a skip",
			root, vector.HeaderTypeLine, contextmaterialize.HeaderTypeLine)
	}
	return root, vector
}

func memberNames(order []contextlock.Member) []string {
	var names []string
	for _, member := range order {
		names = append(names, member.Name)
	}
	return names
}

// TestConformanceEnvironmentsHeader drives contextmaterialize.EmittedOrder and
// Header — the production header writer behind every root-context surface —
// against the header family of vectors/environments.json.
func TestConformanceEnvironmentsHeader(t *testing.T) {
	_, vector := loadEnvironmentsVector(t)
	if len(vector.HeaderCases) == 0 {
		t.Fatal("the vector declares no header cases")
	}
	conformancecoverage.Run(t, "environments/header-cases", vector.HeaderCases,
		func(tc environmentsHeaderCase) string { return tc.Name }, func(t *testing.T, tc environmentsHeaderCase) {
			lock := vectorLockToLock(t, tc.Lock)
			hash, err := lock.Hash()
			if err != nil {
				t.Fatal(err)
			}
			if hash != tc.LockSHA256 {
				t.Fatalf("lock hash %s, want %s", hash, tc.LockSHA256)
			}
			precedence := contextmaterialize.Precedence{Winner: tc.Precedence.Winner, Placement: tc.Precedence.Placement}
			order, err := contextmaterialize.EmittedOrder(lock, precedence)
			if err != nil {
				t.Fatal(err)
			}
			if got := memberNames(order); !reflect.DeepEqual(got, tc.EmittedOrder) {
				t.Fatalf("emitted order %v, want %v", got, tc.EmittedOrder)
			}
			header, err := contextmaterialize.Header(lock, hash, precedence, order)
			if err != nil {
				t.Fatal(err)
			}
			if string(header) != tc.ExpectedBytes {
				t.Fatalf("header bytes differ:\n got %q\nwant %q", header, tc.ExpectedBytes)
			}
			if got := strings.Count(string(header), "\n"); got != tc.LineCount {
				t.Fatalf("line count %d, want %d", got, tc.LineCount)
			}
			if got := contextmaterialize.FileHash(header); got != tc.SHA256 {
				t.Fatalf("header sha256 %s, want %s", got, tc.SHA256)
			}
		})
}

// TestConformanceEnvironmentsMonolithic drives the production assemblers
// behind `profile use` and managed-home provisioning —
// contextmaterialize.Monolithic, Referenced, SystemPrompt, and MCPFile —
// against every materialization case of vectors/environments.json, byte for
// byte against the expected files, and checks the §5.6 surface hash, the
// resolved MCP set, and the env_names union. No case in this family is
// skipped: the referenced form and MCP channel files landed in stage (b).
func TestConformanceEnvironmentsMonolithic(t *testing.T) {
	root, vector := loadEnvironmentsVector(t)
	if len(vector.MaterializationCases) == 0 {
		t.Fatal("the vector declares no materialization cases")
	}
	conformancecoverage.Run(t, "environments/materialization-cases", vector.MaterializationCases,
		func(tc environmentsMaterializationCase) string { return tc.Name }, func(t *testing.T, tc environmentsMaterializationCase) {
			previousWriterVersion := hashing.EnableV2Writers
			hashing.EnableV2Writers = tc.Lock.HashVersion == int(hashing.VersionV2)
			defer func() { hashing.EnableV2Writers = previousWriterVersion }()
			lock := vectorLockToLock(t, tc.Lock)
			hash, err := lock.Hash()
			if err != nil {
				t.Fatal(err)
			}
			if hash != tc.LockSHA256 {
				t.Fatalf("lock hash %s, want %s", hash, tc.LockSHA256)
			}
			precedence := contextmaterialize.Precedence{Winner: tc.Precedence.Winner, Placement: tc.Precedence.Placement}
			packages := map[string]contextmaterialize.Package{}
			for name, pkg := range tc.Packages {
				content := contextmaterialize.Package{HasContext: pkg.HasContext}
				for _, module := range pkg.Modules {
					content.Modules = append(content.Modules, contextmaterialize.Module{
						Module: contextpkg.Module{Path: module.Path, Class: module.Class, Environments: module.Environments},
						Bytes:  []byte(module.Content),
					})
				}
				packages[name] = content
			}
			order, err := contextmaterialize.EmittedOrder(lock, precedence)
			if err != nil {
				t.Fatal(err)
			}
			if got := memberNames(order); !reflect.DeepEqual(got, tc.EmittedOrder) {
				t.Fatalf("emitted order %v, want %v", got, tc.EmittedOrder)
			}
			files := map[string][]byte{}
			var written bool
			switch tc.Surface {
			case "root-context":
				switch tc.Form {
				case contextmaterialize.FormMonolithic:
					var document []byte
					document, written, err = contextmaterialize.Monolithic(lock, hash, precedence, tc.Environment, packages)
					if err == nil && written {
						if len(tc.Files) != 1 {
							t.Fatalf("expected exactly one file for a monolithic surface, vector lists %d", len(tc.Files))
						}
						files[tc.Files[0].Path] = document
					}
				case contextmaterialize.FormReferenced:
					files, written, err = contextmaterialize.Referenced(lock, hash, precedence, tc.Environment, packages)
				default:
					t.Fatalf("unknown form %q", tc.Form)
				}
			case "system-prompt":
				var document []byte
				admission := contextmaterialize.Admission{}
				if tc.MachinePolicy != nil {
					admission.Transitive = tc.MachinePolicy.TransitiveSystemModules
					for _, waiver := range tc.MachinePolicy.SystemModuleWaivers {
						if admission.Waivers == nil {
							admission.Waivers = map[string]bool{}
						}
						admission.Waivers[waiver.Package] = true
					}
				}
				var dropped []contextmaterialize.DroppedModule
				document, written, dropped, err = contextmaterialize.SystemPrompt(lock, precedence, tc.Environment, packages, admission)
				if tc.Error != "" {
					if err == nil {
						t.Fatalf("expected %s, got no error", tc.Error)
					}
					if !strings.Contains(err.Error(), tc.Error) ||
						!strings.Contains(err.Error(), tc.ErrorPackage) ||
						!strings.Contains(err.Error(), tc.ErrorModule) {
						t.Fatalf("error %q names neither %s nor %s/%s", err, tc.Error, tc.ErrorPackage, tc.ErrorModule)
					}
					assertDroppedModules(t, dropped, tc.Dropped)
					err = nil
					break
				}
				if err == nil && written {
					if len(tc.Files) != 1 {
						t.Fatalf("expected exactly one file for a system-prompt surface, vector lists %d", len(tc.Files))
					}
					files[tc.Files[0].Path] = document
				}
				if tc.MachinePolicy != nil {
					admitted, classified := contextmaterialize.ClassifySystemModules(lock, order, packages, tc.Environment, admission)
					assertAdmittedModules(t, admitted, tc.Admitted)
					assertDroppedModules(t, classified, tc.Dropped)
					assertDroppedModules(t, dropped, tc.Dropped)
					assertDropWarnings(t, dropped, tc.Warnings)
				} else if len(dropped) != 0 {
					t.Fatalf("a case without machine_policy dropped %+v", dropped)
				}
			case "mcp":
				var servers []contextmaterialize.MCPServer
				for name, server := range tc.MCPServers {
					servers = append(servers, contextmaterialize.MCPServer{
						Name:         name,
						Transport:    server.Transport,
						Command:      server.Command,
						Args:         server.Args,
						URL:          server.URL,
						EnvNames:     server.EnvNames,
						Environments: server.Environments,
					})
				}
				set, err := contextmaterialize.MCPSet(servers, tc.Environment)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for _, server := range set {
					names = append(names, server.Name)
				}
				if names == nil {
					names = []string{}
				}
				wantSet := tc.MCPSet
				if wantSet == nil {
					wantSet = []string{}
				}
				if !reflect.DeepEqual(names, wantSet) {
					t.Fatalf("mcp set %v, want %v", names, wantSet)
				}
				gotNames := contextmaterialize.MCPEnvNames(set)
				if gotNames == nil {
					gotNames = []string{}
				}
				wantNames := tc.EnvNames
				if wantNames == nil {
					wantNames = []string{}
				}
				if !reflect.DeepEqual(gotNames, wantNames) {
					t.Fatalf("env_names %v, want %v", gotNames, wantNames)
				}
				var path string
				var document []byte
				path, document, written, err = contextmaterialize.MCPFile(tc.Environment, servers)
				if err == nil && written {
					files[path] = document
				}
			default:
				t.Fatalf("unknown surface %q", tc.Surface)
			}
			if err != nil {
				t.Fatal(err)
			}
			if written != tc.FileWritten {
				t.Fatalf("file_written %v, want %v", written, tc.FileWritten)
			}
			if !written {
				if len(tc.Files) != 0 {
					t.Fatalf("the vector lists files for an unwritten surface")
				}
				return
			}
			if len(files) != len(tc.Files) {
				t.Fatalf("produced %d files, vector lists %d", len(files), len(tc.Files))
			}
			for _, file := range tc.Files {
				document, ok := files[file.Path]
				if !ok {
					t.Fatalf("produced no file for vector path %s", file.Path)
				}
				want, err := os.ReadFile(rootPath(t, root, file.Expected))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(document, want) {
					t.Fatalf("%s bytes differ from %s:\n got %q\nwant %q", file.Path, file.Expected, document, want)
				}
				if len(document) != file.Bytes || contextmaterialize.FileHash(document) != file.SHA256 {
					t.Fatalf("%s: %d bytes %s, want %d bytes %s", file.Path, len(document), contextmaterialize.FileHash(document), file.Bytes, file.SHA256)
				}
			}
			if got := contextmaterialize.SurfaceHash(files); got != tc.SurfaceSHA256 {
				t.Fatalf("surface hash %s, want %s", got, tc.SurfaceSHA256)
			}
		})
}

// assertAdmittedModules pins the admitted set: the production
// classification must name exactly the vector's admitted modules in
// emitted order.
func assertAdmittedModules(t *testing.T, admitted []contextmaterialize.ClassifiedModule, want []vectorModuleRef) {
	t.Helper()
	got := make([]vectorModuleRef, 0, len(admitted))
	for _, module := range admitted {
		got = append(got, vectorModuleRef{Package: module.Package, Path: module.Module.Path})
	}
	if want == nil {
		want = []vectorModuleRef{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("admitted %+v, want %+v", got, want)
	}
}

// assertDroppedModules pins the dropped set in emitted order.
func assertDroppedModules(t *testing.T, dropped []contextmaterialize.DroppedModule, want []vectorModuleRef) {
	t.Helper()
	got := make([]vectorModuleRef, 0, len(dropped))
	for _, module := range dropped {
		got = append(got, vectorModuleRef{Package: module.Package, Path: module.Path})
	}
	if want == nil {
		want = []vectorModuleRef{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dropped %+v, want %+v", got, want)
	}
}

// assertDropWarnings pins the drop warnings: one
// context_system_module_dropped per dropped module, in order, naming
// package and path.
func assertDropWarnings(t *testing.T, dropped []contextmaterialize.DroppedModule, want []vectorWarning) {
	t.Helper()
	got := make([]vectorWarning, 0, len(dropped))
	for _, module := range dropped {
		got = append(got, vectorWarning{
			Diagnostic: contextmaterialize.DiagSystemModuleDropped,
			Package:    module.Package,
			Path:       module.Path,
		})
	}
	if want == nil {
		want = []vectorWarning{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings %+v, want %+v", got, want)
	}
}
