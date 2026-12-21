package godriver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/relux-works/curator-rs/internal/buildsource"
	"github.com/relux-works/curator-rs/internal/testgitenv"
	"github.com/relux-works/curator-rs/internal/testtoolchain"
)

// identityProbeMode is a test-only second hidden mode. It exists so a test can
// start this binary through a launcher link and read back the identity the
// started process resolves for itself, which is the only way to observe what
// os.Executable reports for a real launch shape rather than to assume it.
var workerInputTransform func(io.Reader) io.Reader

// workerOutputTransform, when set, wraps the test worker's response stream. It
// is the test-only output seam; the installed worker has none.
var workerOutputTransform func(*os.File) io.Writer

const identityProbeMode = "-curator-test-identity-probe"

// TestMain gives the test binary the same fixed hidden worker mode the
// installed manager has, so every worker test launches a real identity-verified
// process instead of an in-process mock.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == WorkerMode {
		input := io.Reader(os.Stdin)
		if workerInputTransform != nil {
			input = workerInputTransform(input)
		}
		output := io.Writer(os.Stdout)
		if workerOutputTransform != nil {
			output = workerOutputTransform(os.Stdout)
		}
		os.Exit(RunWorker(input, output))
	}
	if len(os.Args) == 2 && os.Args[1] == identityProbeMode {
		os.Exit(runIdentityProbe(os.Stdout))
	}
	restoreGitEnv := testgitenv.Isolate()
	code := m.Run()
	restoreGitEnv()
	// The stub launcher is built once per package run into a scratch
	// directory no test owns; the package run owns it and removes it here.
	if stubOnce.directory != "" {
		_ = os.RemoveAll(stubOnce.directory)
	}
	os.Exit(code)
}

// identityProbe is what a started process reports about itself.
type identityProbe struct {
	Reported string `json:"reported"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Error    string `json:"error"`
}

func runIdentityProbe(out io.Writer) int {
	probe := identityProbe{Reported: managerExecutable()}
	identity, err := resolveExecutableIdentity(probe.Reported)
	if err != nil {
		probe.Error = err.Error()
	} else {
		probe.Path, probe.SHA256, probe.Size = identity.Path, identity.SHA256, identity.Size
	}
	if err := json.NewEncoder(out).Encode(probe); err != nil {
		return 1
	}
	return 0
}

// stubScript mirrors the manager-owned script consumed by testdata/stubgo.
type stubScript struct {
	Version string `json:"version"`

	ListStdout   string `json:"list_stdout"`
	ListStderr   string `json:"list_stderr"`
	ListExit     int    `json:"list_exit"`
	ListSleepMS  int    `json:"list_sleep_ms"`
	ListPadBytes int    `json:"list_pad_bytes"`

	BuildStderr    string `json:"build_stderr"`
	BuildExit      int    `json:"build_exit"`
	BuildSleepMS   int    `json:"build_sleep_ms"`
	Artifact       string `json:"artifact"`
	ArtifactPad    int    `json:"artifact_pad"`
	ArtifactMode   string `json:"artifact_mode"`
	ExtraOutput    string `json:"extra_output"`
	HardlinkSource string `json:"hardlink_source"`

	MutateSourcePath    string `json:"mutate_source_path"`
	MutateSourceContent string `json:"mutate_source_content"`

	PrivateFileName  string `json:"private_file_name"`
	PrivateFileBytes int    `json:"private_file_bytes"`

	SpawnChildren     int    `json:"spawn_children"`
	SpawnPidFile      string `json:"spawn_pid_file"`
	SpawnBarrier      string `json:"spawn_barrier"`
	SpawnReadyDelayMS int    `json:"spawn_ready_delay_ms"`
}

// stubCall is one recorded invocation of the stub Go launcher.
type stubCall struct {
	Argv        []string `json:"argv"`
	Dir         string   `json:"dir"`
	Environment []string `json:"env"`
}

var stubOnce struct {
	sync.Once
	directory string
	path      string
	err       error
}

// stubGoBinary compiles testdata/stubgo once per package test run with the real
// toolchain, so the fake GOROOT contains a real native executable.
func stubGoBinary(t *testing.T) string {
	t.Helper()
	stubOnce.Do(func() {
		directory, err := os.MkdirTemp("", "curator-stubgo-")
		if err != nil {
			stubOnce.err = err
			return
		}
		stubOnce.directory = directory
		output := filepath.Join(directory, "stubgo")
		if runtime.GOOS == "windows" {
			output += ".exe"
		}
		command := exec.Command(testtoolchain.Go(t), "build", "-o", output, "./testdata/stubgo") // #nosec G204 -- fixed test-only build of the local test double
		command.Env = os.Environ()
		if combined, err := command.CombinedOutput(); err != nil {
			stubOnce.err = err
			t.Logf("stubgo build output: %s", combined)
			return
		}
		stubOnce.path = output
	})
	if stubOnce.err != nil {
		t.Fatalf("cannot build the stub Go launcher: %v", stubOnce.err)
	}
	return stubOnce.path
}

// stubGOROOT assembles a fingerprintable fake GOROOT around the stub launcher.
func stubGOROOT(t *testing.T, script stubScript) string {
	t.Helper()
	root := t.TempDir()
	payload, err := os.ReadFile(stubGoBinary(t)) // #nosec G304 -- test-owned stub path
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "bin", platformGoName), payload, 0o755)
	writeTestFile(t, filepath.Join(root, "VERSION"), []byte("go1.25.5\n"), 0o644)
	writeTestFile(t, filepath.Join(root, "pkg", "tool", runtime.GOOS+"_"+runtime.GOARCH, "compile"), payload, 0o755)
	encoded, err := json.Marshal(script)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "curator-stub.json"), encoded, 0o644)
	return mustPhysical(t, root)
}

// workerFixture is one frozen snapshot plus a live session over the stub
// toolchain. Build runs the real worker, so every test observes the real
// process graph.
type workerFixture struct {
	t         *testing.T
	root      string
	buildRoot string
	sourceDir string
	goroot    string
	token     *buildsource.Token
	session   *Session

	// modules and runtimeRoots are the schema-8 declaration the request
	// carries. Both are empty for a schema-6 or schema-7 fixture, which is
	// what every pre-existing test builds.
	modules      []string
	runtimeRoots []string
	// buildRootRel and sourceDirRel are the protocol paths of buildRoot and
	// sourceDir, so a fixture can move its build root out of "build".
	buildRootRel string
	sourceDirRel string
	// buildRootsRel is the skill's whole declared build-root set, which
	// §4.2.3's containment rule is written against. Empty means "the command's
	// own build root is the only one declared", which is every fixture that
	// does not say otherwise.
	buildRootsRel []string
}

// newSnapshotFixture creates the frozen snapshot only, so a test can compute
// script values from its canonical paths before the session starts.
func newSnapshotFixture(t *testing.T) *workerFixture {
	t.Helper()
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	buildRoot := filepath.Join(snapshot, "build")
	sourceDir := filepath.Join(buildRoot, "cmd", "tool")
	writeTestFile(t, filepath.Join(buildRoot, "go.mod"), []byte("module example.test/build\n\ngo 1.23\n"), 0o644)
	writeTestFile(t, filepath.Join(sourceDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
	snapshot = mustPhysical(t, snapshot)
	return &workerFixture{
		t: t, root: snapshot,
		buildRoot:    filepath.Join(snapshot, "build"),
		sourceDir:    filepath.Join(snapshot, "build", "cmd", "tool"),
		buildRootRel: "build",
		sourceDirRel: "build/cmd/tool",
	}
}

// start freezes the snapshot and establishes the session over a stub GOROOT
// carrying script.
func (fixture *workerFixture) start(script stubScript) *workerFixture {
	fixture.t.Helper()
	token, err := buildsource.Validate(fixture.root)
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.token = token
	fixture.goroot = stubGOROOT(fixture.t, script)
	session, err := Establish(context.Background(), Config{
		PrivateBase: fixture.t.TempDir(),
		CuratorGo:   filepath.Join(fixture.goroot, "bin", platformGoName),
	})
	if err != nil {
		fixture.t.Fatal(err)
	}
	fixture.session = session
	fixture.t.Cleanup(func() {
		_ = fixture.token.Close()
		_ = session.Close()
	})
	return fixture
}

func (fixture *workerFixture) request(limits ResourceLimits) BuildRequest {
	object := BuildCommand{"type": "build", "driver": "go-v1", "source_dir": fixture.sourceDirRel}
	if len(fixture.modules) != 0 {
		object["modules"] = append([]string(nil), fixture.modules...)
	}
	return BuildRequest{
		Session:       fixture.session,
		Source:        fixture.token,
		CommandObject: object,
		BuildRoot:     fixture.buildRootRel,
		SourceDir:     fixture.sourceDirRel,
		Command:       "golden-tool",
		Modules:       fixture.modules,
		BuildRoots:    fixture.buildRootsRel,
		RuntimeRoots:  fixture.runtimeRoots,
		Limits:        limits,
	}
}

func (fixture *workerFixture) rootPackage() packageJSON {
	return packageJSON{
		Dir: fixture.sourceDir, ImportPath: "example.test/build/cmd/tool", Name: "main", GoFiles: []string{"main.go"},
		Module: &moduleJSON{
			Path: "example.test/build", Main: true, Dir: fixture.buildRoot,
			GoMod: filepath.Join(fixture.buildRoot, "go.mod"), GoVersion: "1.23",
		},
	}
}

// calls returns every recorded stub launcher invocation, including the three
// package-independent bootstrap probes.
func (fixture *workerFixture) calls() []stubCall {
	fixture.t.Helper()
	cache := environmentMap(fixture.session.Environment())["GOCACHE"]
	payload, err := os.ReadFile(filepath.Join(cache, "curator-stub-calls.jsonl")) // #nosec G304 -- operation-private test path
	if err != nil {
		fixture.t.Fatalf("cannot read stub call log: %v", err)
	}
	var calls []stubCall
	decoder := json.NewDecoder(bytes.NewReader(payload))
	for decoder.More() {
		var call stubCall
		if err := decoder.Decode(&call); err != nil {
			fixture.t.Fatalf("cannot decode stub call log: %v", err)
		}
		calls = append(calls, call)
	}
	return calls
}

// sourceAwareCalls returns only the go list and go build invocations.
func (fixture *workerFixture) sourceAwareCalls() []stubCall {
	var result []stubCall
	for _, call := range fixture.calls() {
		if len(call.Argv) != 0 && (call.Argv[0] == "list" || call.Argv[0] == "build") {
			result = append(result, call)
		}
	}
	return result
}

func encodePackages(t *testing.T, packages ...packageJSON) []byte {
	t.Helper()
	var payload []byte
	for _, item := range packages {
		encoded, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		payload = append(payload, encoded...)
		payload = append(payload, '\n')
	}
	return payload
}
