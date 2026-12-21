package environments

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/conformancecoverage"
	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/hashing"
)

// snapshotAcquisitionCase mirrors one case of vectors/snapshot-acquisition.json.
type snapshotAcquisitionCase struct {
	Name           string `json:"name"`
	Fixture        string `json:"fixture"`
	Expected       string `json:"expected"`
	ExpectedSHA256 string `json:"expected_sha256"`
	Files          []struct {
		Path   string `json:"path"`
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// snapshotAcquisitionVector mirrors vectors/snapshot-acquisition.json
// (environments §1.2). Fields the test does not consume are left undeclared.
type snapshotAcquisitionVector struct {
	Cases           []snapshotAcquisitionCase `json:"cases"`
	ProtocolVersion string                    `json:"protocol_version"`
}

func acquisitionGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestConformanceSnapshotAcquisition drives gitops.Extract (the production
// acquisition path of internal/snapshot and internal/closure) against the
// suite's byte-exact vector. vectors/snapshot-acquisition.json is declared for
// this package in .github/ci/root-artifacts.tsv, so a root that publishes no
// such vector (the historical rc.9 suite) defers the whole package and this case
// records the `root-unset` skip -- the one class .github/ci/skip-classes.tsv
// admits only for a deferred package. A root that serves the package and then
// omits the vector never reaches `go test`: suite-plan.sh names the missing
// family first, and a CI_REQUIRE_FULL_ROOT lane fails there.
func TestConformanceSnapshotAcquisition(t *testing.T) {
	root := suiteRoot(t)
	vectorPath := rootPath(t, root, "vectors/snapshot-acquisition.json")
	payload := requireFamily(t, root, "vectors/snapshot-acquisition.json")
	var vector snapshotAcquisitionVector
	if err := json.Unmarshal(payload, &vector); err != nil {
		t.Fatalf("decoding %s: %v", vectorPath, err)
	}
	if len(vector.Cases) == 0 {
		t.Fatalf("%s declares no cases", vectorPath)
	}
	conformancecoverage.RunOutcomes(t, "snapshot-acquisition/cases", vector.Cases,
		func(tc snapshotAcquisitionCase) string { return tc.Name }, func(t *testing.T, tc snapshotAcquisitionCase) conformancecoverage.Observation {
			fixture := rootPath(t, root, tc.Fixture)
			wantHash := readRootFile(t, root, tc.Expected)
			if wantHash != tc.ExpectedSHA256 {
				t.Fatalf("expected file %s (%s) disagrees with vector expected_sha256 (%s)", tc.Expected, wantHash, tc.ExpectedSHA256)
			}
			// Commit every listed file with its exact bytes, bypassing the
			// fixture's own "* text=auto" attribute.
			repo := t.TempDir()
			acquisitionGit(t, repo, "init", "-q", "-b", "main")
			var wantPaths []string
			for _, file := range tc.Files {
				source := filepath.Join(fixture, filepath.FromSlash(file.Path))
				raw, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(raw)
				if got := "sha256:" + hex.EncodeToString(sum[:]); got != file.SHA256 || int64(len(raw)) != file.Bytes {
					t.Fatalf("fixture %s on disk (%s, %d bytes) does not match the vector (%s, %d bytes); the checkout normalized it", file.Path, got, len(raw), file.SHA256, file.Bytes)
				}
				oid := acquisitionGit(t, repo, "hash-object", "-w", "--no-filters", "--", source)
				acquisitionGit(t, repo, "update-index", "--add", "--cacheinfo", "100644,"+oid+","+file.Path)
				wantPaths = append(wantPaths, file.Path)
			}
			sort.Strings(wantPaths)
			tree := acquisitionGit(t, repo, "write-tree")
			commit := acquisitionGit(t, repo, "commit-tree", tree, "-m", "vector")
			acquisitionGit(t, repo, "update-ref", "refs/heads/main", commit)

			var hashFailures []string
			for _, autocrlf := range []string{"true", "false"} {
				t.Run("autocrlf="+autocrlf, func(t *testing.T) {
					acquisitionGit(t, repo, "config", "core.autocrlf", autocrlf)
					dest := filepath.Join(t.TempDir(), "snap")
					if err := gitops.Extract(repo, commit, dest); err != nil {
						t.Fatal(err)
					}
					var gotPaths []string
					err := filepath.WalkDir(dest, func(path string, d fs.DirEntry, err error) error {
						if err != nil {
							return err
						}
						if !d.IsDir() {
							rel, _ := filepath.Rel(dest, path)
							gotPaths = append(gotPaths, filepath.ToSlash(rel))
						}
						return nil
					})
					if err != nil {
						t.Fatal(err)
					}
					sort.Strings(gotPaths)
					if strings.Join(gotPaths, "\n") != strings.Join(wantPaths, "\n") {
						t.Fatalf("snapshot entries %v, want exactly %v", gotPaths, wantPaths)
					}
					for _, file := range tc.Files {
						want, _ := os.ReadFile(filepath.Join(fixture, filepath.FromSlash(file.Path)))
						got, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(file.Path)))
						if err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(got, want) {
							t.Fatalf("%s: snapshot bytes differ from the committed blob", file.Path)
						}
					}
					subst, _ := os.ReadFile(filepath.Join(dest, "subst.txt"))
					if !bytes.Contains(subst, []byte("$Format:%H$")) || !bytes.Contains(subst, []byte("$Format:%h$")) {
						t.Fatalf("export-subst placeholders expanded: %q", subst)
					}
					crlf, _ := os.ReadFile(filepath.Join(dest, "crlf.txt"))
					if !bytes.Contains(crlf, []byte("\r\n")) {
						t.Fatalf("crlf.txt lost CRLF: %q", crlf)
					}
					mixed, _ := os.ReadFile(filepath.Join(dest, "mixed.txt"))
					if !bytes.Contains(mixed, []byte("\r\n")) || !bytes.Contains(bytes.ReplaceAll(mixed, []byte("\r\n"), nil), []byte("\n")) {
						t.Fatalf("mixed.txt lost mixed endings: %q", mixed)
					}
					// Historical vectors pin the frozen v1 algorithm. rc.14
					// exercises the manager's actual new-write selection.
					version := hashing.VersionV1
					if vector.ProtocolVersion == "1.0.0-rc.14" {
						version = hashing.WriteVersion()
					}
					got, err := hashing.ContentSHA256WithVersion(dest, nil, version)
					if err != nil {
						t.Fatal(err)
					}
					if got != wantHash {
						// Keep exercising extraction and byte checks for both
						// settings. Only the measured hash mismatch is eligible
						// for exact case/digest gap accounting at the parent gate.
						reason := fmt.Sprintf("autocrlf=%s: content hash %s, want %s", autocrlf, got, wantHash)
						t.Log(reason)
						hashFailures = append(hashFailures, reason)
					}
				})
			}
			return conformancecoverage.Observation{FailureReason: strings.Join(hashFailures, "; ")}
		})
}
