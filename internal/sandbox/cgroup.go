package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Limits bounds a tree of sandbox processes through a cgroup v2 directory
// delegated to the service user. Capping one process is not enough: Maven
// forks a test JVM, and it is the tree that exhausts a small host.
//
// A session that cannot enter the cgroup fails instead of running unbounded —
// a limit that silently does not apply is worse than no limit, because the
// deployment believes it is protected.
type Limits struct {
	Dir       string // delegated cgroup v2 directory; empty means the default
	MaxBytes  int64  // 0 disables the memory limit
	SwapBytes int64  // <0 leaves swap untouched; 0 forbids swap; >0 caps it
	CPUQuota  int64  // microseconds of CPU per 100ms period; 0 disables it
}

const cpuPeriod = 100_000

// enabled reports whether any limit is configured.
func (m *Limits) enabled() bool {
	return m != nil && (m.MaxBytes > 0 || m.CPUQuota > 0)
}

const defaultCgroupDir = "/sys/fs/cgroup/ratchet-sandbox"

func (m *Limits) dir() string {
	if m != nil && m.Dir != "" {
		return m.Dir
	}
	return defaultCgroupDir
}

// prepare writes the limits. It is idempotent, so it runs before every
// command: the cgroup is shared by the service and must survive restarts.
func (m *Limits) prepare() error {
	if !m.enabled() {
		return nil
	}
	dir := m.dir()
	if m.MaxBytes > 0 {
		if err := os.WriteFile(filepath.Join(dir, "memory.max"),
			[]byte(strconv.FormatInt(m.MaxBytes, 10)), 0o644); err != nil {
			return fmt.Errorf("sandbox: cannot set memory limit in %s: %w", dir, err)
		}
		if m.SwapBytes >= 0 {
			if err := os.WriteFile(filepath.Join(dir, "memory.swap.max"),
				[]byte(strconv.FormatInt(m.SwapBytes, 10)), 0o644); err != nil {
				return fmt.Errorf("sandbox: cannot set swap limit in %s: %w", dir, err)
			}
		}
	}
	if m.CPUQuota > 0 {
		val := fmt.Sprintf("%d %d", m.CPUQuota, cpuPeriod)
		if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(val), 0o644); err != nil {
			return fmt.Errorf("sandbox: cannot set cpu limit in %s: %w", dir, err)
		}
	}
	return nil
}

// join moves a started process into the cgroup; its children inherit it.
func (m *Limits) join(pid int) error {
	if !m.enabled() {
		return nil
	}
	if err := os.WriteFile(filepath.Join(m.dir(), "cgroup.procs"),
		[]byte(strconv.Itoa(pid)), 0o644); err != nil {
		return fmt.Errorf("sandbox: cannot move process into %s: %w", m.dir(), err)
	}
	return nil
}

// Preflight verifies the delegated directory accepts the configured limits,
// before the service starts rather than on the first fix.
func (m *Limits) Preflight() error {
	if !m.enabled() {
		return nil
	}
	dir := m.dir()
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("sandbox: memory limit needs a delegated cgroup at %s (see deploy/cgroup-delegate.sh): %v", dir, err)
	}
	files := []string{"memory.max", "memory.swap.max"}
	if m.CPUQuota > 0 {
		files = append(files, "cpu.max")
	}
	for _, name := range files {
		p := filepath.Join(dir, name)
		cur, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("sandbox: %s is not readable: %w", p, err)
		}
		if err := os.WriteFile(p, cur, 0o644); err != nil {
			return fmt.Errorf("sandbox: %s is not writable by this user (chown the delegated directory): %w", p, err)
		}
	}
	return nil
}

// ParseQuantity reads "900Mi", "2Gi", "512M", "1048576" into bytes.
func ParseQuantity(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty quantity")
	}
	units := []struct {
		suffix string
		mult   int64
	}{
		{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40},
		{"K", 1_000}, {"M", 1_000_000}, {"G", 1_000_000_000}, {"T", 1_000_000_000_000},
	}
	mult := int64(1)
	num := s
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			mult = u.mult
			num = strings.TrimSuffix(s, u.suffix)
			break
		}
	}
	v, err := strconv.ParseInt(strings.TrimSpace(num), 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid quantity %q", s)
	}
	return v * mult, nil
}

// streams carries what a command printed on each channel.
type streams struct {
	stdout string
	stderr string
}

// runLimited is run() with the process tree placed in the memory cgroup and
// its two output streams kept apart.
func runLimited(ctx context.Context, dir string, env []string, stdin []byte,
	limit *Limits, name string, args ...string) (*streams, error) {
	if !limit.enabled() {
		out, errOut, err := runSep(ctx, dir, env, stdin, name, args...)
		return &streams{stdout: out, stderr: errOut}, err
	}
	if err := limit.prepare(); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	cmd.Env = append(cmd.Env, env...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if err := limit.join(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return &streams{stdout: out.String(), stderr: errBuf.String()}, err
	}
	err := cmd.Wait()
	return &streams{stdout: out.String(), stderr: errBuf.String()}, err
}

// ParseCPU reads "1", "1.5" or "500m" into a quota for a 100ms period.
func ParseCPU(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty cpu quantity")
	}
	if strings.HasSuffix(s, "m") {
		milli, err := strconv.ParseInt(strings.TrimSuffix(s, "m"), 10, 64)
		if err != nil || milli <= 0 {
			return 0, fmt.Errorf("invalid cpu quantity %q", s)
		}
		return milli * cpuPeriod / 1000, nil
	}
	cores, err := strconv.ParseFloat(s, 64)
	if err != nil || cores <= 0 {
		return 0, fmt.Errorf("invalid cpu quantity %q", s)
	}
	quota := int64(cores * float64(cpuPeriod))
	if quota <= 0 {
		return 0, fmt.Errorf("invalid cpu quantity %q", s)
	}
	return quota, nil
}
