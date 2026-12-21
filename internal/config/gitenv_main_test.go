package config

import (
	"os"
	"testing"

	"github.com/relux-works/curator-rs/internal/testgitenv"
)

// TestMain keeps every git this package's tests run off the operator's
// global and system git config; see internal/testgitenv.
func TestMain(m *testing.M) {
	restoreGitEnv := testgitenv.Isolate()
	// Primary overrides must not hide per-test legacy selections.
	for _, key := range []string{"CURATOR_CONFIG", "CURATOR_HOME", "CURATOR_SYSTEM_CONFIG", "CURATOR_GLOBAL_USER_BIN", "HALIGWARD_CONFIG", "HALIGWARD_HOME", "HALIGWARD_SYSTEM_CONFIG", "HALIGWARD_GLOBAL_USER_BIN", "ARCHON_CONFIG", "ARCHON_HOME", "ARCHON_SYSTEM_CONFIG", "ARCHON_GLOBAL_USER_BIN"} {
		if err := os.Unsetenv(key); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	restoreGitEnv()
	os.Exit(code)
}
