package harnessboundary

import (
	"os"
	"testing"

	"github.com/relux-works/curator-rs/internal/testgitenv"
)

func TestMain(m *testing.M) {
	cleanup := testgitenv.Isolate()
	code := m.Run()
	cleanup()
	os.Exit(code)
}
