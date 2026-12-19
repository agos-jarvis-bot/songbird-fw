// Package env implements the CI-bpf environment preflight (Test Plan §5, ADR-0019).
//
// Privileged tests in Songbird are marked with the `//go:build bpf` build tag
// so CI-fast (`go test ./...`) skips them automatically. CI-bpf compiles and
// runs `test/env` first under `sudo` to verify that the runner satisfies the
// kernel, BTF, capability, bpffs and userspace tool prerequisites before any
// BPF or netns test executes.
package env

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// DefaultMinMajor and DefaultMinMinor define the minimum supported kernel
// version from ADR-0013 (6.6, required for TCX).
const (
	DefaultMinMajor = 6
	DefaultMinMinor = 6
)

// Status represents the outcome of a single preflight check.
type Status string

// Possible outcomes for a preflight check.
const (
	StatusPass Status = "PASS"
	StatusFail Status = "FAIL"
	StatusInfo Status = "INFO"
)

// CheckResult records the outcome of one environment check.
type CheckResult struct {
	Name     string
	Required bool
	Status   Status
	Detail   string
}

// Report aggregates the runner identity and all preflight check results.
type Report struct {
	Kernel string
	Distro string
	Checks []CheckResult
}

// OK reports whether every required check in the report passed.
func (r Report) OK() bool {
	for _, c := range r.Checks {
		if c.Required && c.Status == StatusFail {
			return false
		}
	}
	return true
}

// Markdown formats the report as a Markdown section suitable for the job log
// and $GITHUB_STEP_SUMMARY (ADR-0019 decision 4).
func (r Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### CI-bpf preflight (`test/env`)\n\n")
	fmt.Fprintf(&b, "- **Kernel:** `%s`\n", r.Kernel)
	if r.Distro != "" {
		fmt.Fprintf(&b, "- **Runner:** %s (%d CPUs, %s/%s)\n", r.Distro, runtime.NumCPU(), runtime.GOOS, runtime.GOARCH)
	}
	b.WriteString("\n| Check | Req. | Result | Detail |\n|---|---|---|---|\n")
	esc := strings.NewReplacer("|", `\|`, "\n", " ")
	for _, c := range r.Checks {
		req := "info"
		if c.Required {
			req = "**req**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", c.Name, req, c.Status, esc.Replace(c.Detail))
	}
	b.WriteString("\n")
	return b.String()
}

// ParseKernelVersion extracts the numeric major and minor components from a
// Linux uname release string (e.g. "6.12.117", "7.0.0-48-generic", "6.6.0-rc1").
func ParseKernelVersion(release string) (int, int, error) {
	rel := strings.TrimSpace(release)
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("unrecognised kernel release %q", release)
	}
	maj, err := strconv.Atoi(leadingDigits(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel major in %q: %w", release, err)
	}
	minPart := leadingDigits(parts[1])
	if minPart == "" {
		return 0, 0, fmt.Errorf("invalid kernel minor in %q", release)
	}
	minVal, err := strconv.Atoi(minPart)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel minor in %q: %w", release, err)
	}
	return maj, minVal, nil
}

// ParseFloor parses a "major.minor" kernel floor specification such as "6.6".
func ParseFloor(spec string) (int, int, error) {
	s := strings.TrimSpace(spec)
	parts := strings.Split(s, ".")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid kernel floor %q: expected major.minor", spec)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, fmt.Errorf("invalid kernel floor major in %q", spec)
	}
	minVal, err := strconv.Atoi(parts[1])
	if err != nil || minVal < 0 {
		return 0, 0, fmt.Errorf("invalid kernel floor minor in %q", spec)
	}
	return maj, minVal, nil
}

// KernelMeetsFloor checks whether release is at least minMajor.minMinor.
func KernelMeetsFloor(release string, minMajor, minMinor int) error {
	maj, minVal, err := ParseKernelVersion(release)
	if err != nil {
		return err
	}
	if maj > minMajor || (maj == minMajor && minVal >= minMinor) {
		return nil
	}
	return fmt.Errorf("kernel %s is below minimum %d.%d (ADR-0013)", release, minMajor, minMinor)
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// RunPreflight executes all CI-bpf environment checks against the live host.
func RunPreflight(minMajor, minMinor int) Report {
	rel := kernelRelease()
	rep := Report{
		Kernel: rel,
		Distro: readDistro(),
	}

	type checkDef struct {
		name     string
		required bool
		fn       func() (string, error)
	}

	checks := []checkDef{
		{
			name:     fmt.Sprintf("kernel >= %d.%d (ADR-0013)", minMajor, minMinor),
			required: true,
			fn:       func() (string, error) { return checkKernel(rel, minMajor, minMinor) },
		},
		{
			name:     "kernel BTF (/sys/kernel/btf/vmlinux)",
			required: true,
			fn:       checkBTF,
		},
		{
			name:     "privileges (root, CAP_BPF, CAP_NET_ADMIN)",
			required: true,
			fn:       checkCapabilities,
		},
		{
			name:     "bpffs mounted and writable (/sys/fs/bpf)",
			required: true,
			fn:       checkBPFFS,
		},
		{
			name:     "iproute2 (ip)",
			required: true,
			fn:       checkIPRoute2,
		},
		{
			name:     "kernel config (informational)",
			required: false,
			fn:       func() (string, error) { return checkKconfig(rel) },
		},
	}

	for _, c := range checks {
		detail, err := c.fn()
		res := CheckResult{
			Name:     c.name,
			Required: c.required,
			Status:   StatusPass,
			Detail:   detail,
		}
		switch {
		case err != nil:
			if c.required {
				res.Status = StatusFail
			} else {
				res.Status = StatusInfo
			}
			res.Detail = strings.TrimSpace(detail + " " + err.Error())
		case !c.required:
			res.Status = StatusInfo
		}
		rep.Checks = append(rep.Checks, res)
	}

	return rep
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

func readDistro() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func checkKernel(release string, minMajor, minMinor int) (string, error) {
	if err := KernelMeetsFloor(release, minMajor, minMinor); err != nil {
		return "", err
	}
	return release, nil
}

func checkBTF() (string, error) {
	const path = "/sys/kernel/btf/vmlinux"
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("missing %s (CONFIG_DEBUG_INFO_BTF required for CO-RE): %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("%s not readable: %w", path, err)
	}
	_ = f.Close()
	return fmt.Sprintf("%d KiB", st.Size()>>10), nil
}

func checkCapabilities() (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("euid=%d (must run as root with sudo)", os.Geteuid())
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return "", fmt.Errorf("capget: %w", err)
	}
	eff := uint64(data[0].Effective) | uint64(data[1].Effective)<<32

	required := []struct {
		name string
		cap  uint
	}{
		{"CAP_BPF", unix.CAP_BPF},
		{"CAP_NET_ADMIN", unix.CAP_NET_ADMIN},
	}
	var missing []string
	for _, r := range required {
		if eff&(1<<r.cap) == 0 {
			missing = append(missing, r.name)
		}
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("missing effective capabilities: %s", strings.Join(missing, ", "))
	}
	return fmt.Sprintf("euid=0, CapEff=%#x", eff), nil
}

func checkBPFFS() (string, error) {
	const dir = "/sys/fs/bpf"
	var st unix.Statfs_t
	note := "already mounted"
	if err := unix.Statfs(dir, &st); err != nil || st.Type != unix.BPF_FS_MAGIC {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return "", fmt.Errorf("create %s: %w", dir, err)
		}
		if err := unix.Mount("bpf", dir, "bpf", 0, ""); err != nil {
			return "", fmt.Errorf("mount bpffs on %s: %w", dir, err)
		}
		note = "mounted by preflight"
	}
	// bpffs does not allow regular files, but directories verify mount writability.
	probeDir, err := os.MkdirTemp(dir, "songbird-preflight-*")
	if err != nil {
		return note, fmt.Errorf("%s is not writable: %w", dir, err)
	}
	if err := os.Remove(probeDir); err != nil {
		return note, fmt.Errorf("cleanup %s: %w", probeDir, err)
	}
	return note + "; writable", nil
}

func checkIPRoute2() (string, error) {
	path, err := exec.LookPath("ip")
	if err != nil {
		return "", fmt.Errorf("iproute2 (ip) not found in PATH: %w", err)
	}
	out, err := exec.Command("ip", "-V").CombinedOutput()
	if err != nil {
		return path, fmt.Errorf("ip -V failed: %w", err)
	}
	return fmt.Sprintf("%s (%s)", path, strings.TrimSpace(string(out))), nil
}

func checkKconfig(release string) (string, error) {
	src, rc, err := openKconfig(release)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()

	want := []string{
		"BPF_SYSCALL", "BPF_JIT", "DEBUG_INFO_BTF", "NET_NS", "VETH",
		"VLAN_8021Q", "NET_SCH_INGRESS", "NET_CLS_BPF", "BPF_LSM", "XDP_SOCKETS",
	}
	got := make(map[string]string, len(want))
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := sc.Text()
		for _, w := range want {
			if v, ok := strings.CutPrefix(line, "CONFIG_"+w+"="); ok {
				got[w] = v
			}
		}
	}
	if err := sc.Err(); err != nil {
		return src, err
	}
	parts := make([]string, 0, len(want))
	for _, w := range want {
		v := got[w]
		if v == "" {
			v = "n"
		}
		parts = append(parts, w+"="+v)
	}
	return src + ": " + strings.Join(parts, " "), nil
}

func openKconfig(release string) (string, io.ReadCloser, error) {
	if f, err := os.Open("/proc/config.gz"); err == nil {
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return "", nil, err
		}
		return "/proc/config.gz", struct {
			io.Reader
			io.Closer
		}{gz, multiCloser{gz, f}}, nil
	}
	bootFS := os.DirFS("/boot")
	name := "config-" + release
	if f, err := bootFS.Open(name); err == nil {
		return "/boot/" + name, f, nil
	}
	return "", nil, errors.New("neither /proc/config.gz nor /boot/config-<release> is present")
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	var first error
	for _, c := range m {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

var _ fs.File = (fs.File)(nil)
