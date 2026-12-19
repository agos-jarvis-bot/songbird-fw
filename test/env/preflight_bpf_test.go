//go:build bpf

package env

import (
	"os"
	"testing"
)

// TestPreflight verifies that the CI-bpf runner satisfies every prerequisite
// from Test Plan §5 and ADR-0013/ADR-0019 before privileged tests run.
//
// Set SONGBIRD_MIN_KERNEL=major.minor to override the default 6.6 floor (used
// to verify that the preflight fails when the floor is above the runner kernel).
// Set SONGBIRD_ENV_SUMMARY=<path> (typically $GITHUB_STEP_SUMMARY) to append
// the Markdown summary including the kernel release.
func TestPreflight(t *testing.T) {
	minMaj, minMin := DefaultMinMajor, DefaultMinMinor
	if raw := os.Getenv("SONGBIRD_MIN_KERNEL"); raw != "" {
		var err error
		minMaj, minMin, err = ParseFloor(raw)
		if err != nil {
			t.Fatalf("SONGBIRD_MIN_KERNEL: %v", err)
		}
	}

	rep := RunPreflight(minMaj, minMin)
	md := rep.Markdown()

	t.Logf("Kernel release: %s\n%s", rep.Kernel, md)

	if summaryPath := os.Getenv("SONGBIRD_ENV_SUMMARY"); summaryPath != "" {
		if err := appendSummary(summaryPath, md); err != nil {
			t.Logf("warning: write summary %s: %v", summaryPath, err)
		}
	}

	for _, c := range rep.Checks {
		if c.Required && c.Status == StatusFail {
			t.Errorf("preflight %s: %s", c.Name, c.Detail)
		}
	}
}

func appendSummary(path, content string) error {
	// #nosec G304,G703 -- path comes from CI environment variable GITHUB_STEP_SUMMARY.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(content)
	return err
}
