package launchspec_test

import (
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/launchspec"
)

func TestResolveResumeContinueAliasParity(t *testing.T) {
	rt := &launchspec.RuntimeSnapshot{
		Seat:               "lead",
		LastConversationID: "conv-99",
	}

	for _, raw := range []string{launchspec.ResumeLast, "LAST", launchspec.ResumeContinue, "CONTINUE", "  continue  "} {
		cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, nil)
		if !cont || rid != "" || label != launchspec.ResumeLast {
			t.Fatalf("ResolveResume(%q, nil) = (%v, %q, %q), want (true, \"\", %q)", raw, cont, rid, label, launchspec.ResumeLast)
		}
		cont, rid, label = launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, rt)
		if cont || rid != "conv-99" || label != "conv-99" {
			t.Fatalf("ResolveResume(%q, rt) = (%v, %q, %q), want (false, \"conv-99\", \"conv-99\")", raw, cont, rid, label)
		}
	}

	for _, raw := range []string{"", launchspec.ResumeNew, "NEW"} {
		cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: raw}, rt)
		if cont || rid != "" || label != launchspec.ResumeNew {
			t.Fatalf("ResolveResume(%q, rt) = (%v, %q, %q), want (false, \"\", %q)", raw, cont, rid, label, launchspec.ResumeNew)
		}
	}

	// Substring IDs MUST remain literal conversation IDs.
	cont, rid, label := launchspec.ResolveResume(launchspec.LaunchSpec{Resume: "sess-continue-1"}, nil)
	if cont || rid != "sess-continue-1" || label != "sess-continue-1" {
		t.Fatalf("ResolveResume(sess-continue-1, nil) = (%v, %q, %q), want literal ID", cont, rid, label)
	}

	banner := launchspec.FormatBanner(launchspec.LaunchSpec{
		Seat:    "lead",
		Harness: "antigravity",
		Resume:  launchspec.ResumeContinue,
	}, nil, "dry-run")
	if !strings.Contains(banner, "resume=last [dry-run]") {
		t.Fatalf("FormatBanner(resume=continue) = %q, want resume=last [dry-run]", banner)
	}
}
