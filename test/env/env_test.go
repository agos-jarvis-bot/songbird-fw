package env

import (
	"strings"
	"testing"
)

func TestParseKernelVersion(t *testing.T) {
	cases := []struct {
		release string
		maj     int
		min     int
		wantErr bool
	}{
		{"6.6.0", 6, 6, false},
		{"6.12.117", 6, 12, false},
		{"7.0.0-48-generic", 7, 0, false},
		{"6.6-rc1", 6, 6, false},
		{"6.1.0-25-amd64", 6, 1, false},
		{"", 0, 0, true},
		{"not-a-kernel", 0, 0, true},
		{"6.", 0, 0, true},
	}
	for _, tc := range cases {
		maj, minVal, err := ParseKernelVersion(tc.release)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseKernelVersion(%q): expected error, got %d.%d", tc.release, maj, minVal)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseKernelVersion(%q): unexpected error: %v", tc.release, err)
			continue
		}
		if maj != tc.maj || minVal != tc.min {
			t.Errorf("ParseKernelVersion(%q) = %d.%d, want %d.%d", tc.release, maj, minVal, tc.maj, tc.min)
		}
	}
}

func TestParseFloor(t *testing.T) {
	cases := []struct {
		spec    string
		maj     int
		min     int
		wantErr bool
	}{
		{"6.6", 6, 6, false},
		{"99.0", 99, 0, false},
		{"6.6.0", 0, 0, true},
		{"6", 0, 0, true},
		{"-1.0", 0, 0, true},
		{"abc.def", 0, 0, true},
	}
	for _, tc := range cases {
		maj, minVal, err := ParseFloor(tc.spec)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseFloor(%q): expected error, got %d.%d", tc.spec, maj, minVal)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseFloor(%q): unexpected error: %v", tc.spec, err)
			continue
		}
		if maj != tc.maj || minVal != tc.min {
			t.Errorf("ParseFloor(%q) = %d.%d, want %d.%d", tc.spec, maj, minVal, tc.maj, tc.min)
		}
	}
}

func TestKernelMeetsFloor(t *testing.T) {
	cases := []struct {
		release string
		minMaj  int
		minMin  int
		wantOK  bool
	}{
		{"6.6.0", 6, 6, true},
		{"6.12.117", 6, 6, true},
		{"7.0.0-48-generic", 6, 6, true},
		{"6.5.13", 6, 6, false},
		{"5.15.0-100-generic", 6, 6, false},
		{"7.0.0-48-generic", 99, 0, false},
	}
	for _, tc := range cases {
		err := KernelMeetsFloor(tc.release, tc.minMaj, tc.minMin)
		if tc.wantOK && err != nil {
			t.Errorf("KernelMeetsFloor(%q, %d.%d) failed: %v", tc.release, tc.minMaj, tc.minMin, err)
		}
		if !tc.wantOK && err == nil {
			t.Errorf("KernelMeetsFloor(%q, %d.%d) succeeded, want error", tc.release, tc.minMaj, tc.minMin)
		}
	}
}

func TestReportOKAndMarkdown(t *testing.T) {
	rep := Report{
		Kernel: "7.0.0-azure",
		Distro: "Ubuntu 26.04 LTS",
		Checks: []CheckResult{
			{Name: "kernel >= 6.6", Required: true, Status: StatusPass, Detail: "7.0.0-azure"},
			{Name: "kconfig", Required: false, Status: StatusInfo, Detail: "BPF_SYSCALL=y"},
		},
	}
	if !rep.OK() {
		t.Fatalf("expected Report.OK() to be true")
	}
	md := rep.Markdown()
	if !strings.Contains(md, "7.0.0-azure") || !strings.Contains(md, "PASS") {
		t.Errorf("unexpected Markdown output:\n%s", md)
	}

	rep.Checks = append(rep.Checks, CheckResult{
		Name: "bpffs", Required: true, Status: StatusFail, Detail: "not writable",
	})
	if rep.OK() {
		t.Fatalf("expected Report.OK() to be false when a required check fails")
	}
}
