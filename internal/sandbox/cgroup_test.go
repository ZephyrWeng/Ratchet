package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseQuantity(t *testing.T) {
	cases := map[string]int64{
		"900Mi": 900 << 20,
		"2Gi":   2 << 30,
		"512M":  512_000_000,
		"4096":  4096,
	}
	for in, want := range cases {
		got, err := ParseQuantity(in)
		if err != nil || got != want {
			t.Errorf("ParseQuantity(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "abc", "0Mi", "-5Mi", "900MB"} {
		if _, err := ParseQuantity(bad); err == nil {
			t.Errorf("ParseQuantity(%q) should fail", bad)
		}
	}
}

func TestLimitsWritesLimitsAndJoins(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"memory.max", "memory.swap.max", "cgroup.procs"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("max\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &Limits{Dir: dir, MaxBytes: 900 << 20, SwapBytes: 128 << 20}

	if err := m.prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	mem, _ := os.ReadFile(filepath.Join(dir, "memory.max"))
	if strings.TrimSpace(string(mem)) != "943718400" {
		t.Errorf("memory.max = %q", mem)
	}
	swap, _ := os.ReadFile(filepath.Join(dir, "memory.swap.max"))
	if strings.TrimSpace(string(swap)) != "134217728" {
		t.Errorf("memory.swap.max = %q", swap)
	}

	if err := m.join(4242); err != nil {
		t.Fatalf("join: %v", err)
	}
	procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	if strings.TrimSpace(string(procs)) != "4242" {
		t.Errorf("cgroup.procs = %q", procs)
	}
}

func TestLimitsZeroSwapIsWritten(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"memory.max", "memory.swap.max"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("max\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &Limits{Dir: dir, MaxBytes: 512 << 20, SwapBytes: 0}
	if err := m.prepare(); err != nil {
		t.Fatal(err)
	}
	swap, _ := os.ReadFile(filepath.Join(dir, "memory.swap.max"))
	if strings.TrimSpace(string(swap)) != "0" {
		t.Errorf("swap limit of zero must be written, got %q", swap)
	}
}

func TestLimitsDisabledWhenZero(t *testing.T) {
	m := &Limits{Dir: "/nonexistent", MaxBytes: 0}
	if err := m.prepare(); err != nil {
		t.Fatalf("disabled limit must not touch the filesystem: %v", err)
	}
	if err := m.Preflight(); err != nil {
		t.Fatalf("disabled limit must not preflight: %v", err)
	}
}

func TestLimitsPreflightReportsMissingCgroup(t *testing.T) {
	m := &Limits{Dir: filepath.Join(t.TempDir(), "missing"), MaxBytes: 1 << 20}
	if err := m.Preflight(); err == nil || !strings.Contains(err.Error(), "delegated cgroup") {
		t.Fatalf("err = %v, want a hint about the delegated cgroup", err)
	}
}

func TestLimitsPreflightRejectsReadOnlyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dir := t.TempDir()
	for _, name := range []string{"memory.max", "memory.swap.max"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("max\n"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	m := &Limits{Dir: dir, MaxBytes: 1 << 20}
	if err := m.Preflight(); err == nil || !strings.Contains(err.Error(), "not writable") {
		t.Fatalf("err = %v, want not writable", err)
	}
}

func TestParseCPUReadsCoresAndMillicores(t *testing.T) {
	cases := map[string]int64{
		"1":    100000,
		"1.5":  150000,
		"500m": 50000,
		"2":    200000,
	}
	for in, want := range cases {
		got, err := ParseCPU(in)
		if err != nil || got != want {
			t.Errorf("ParseCPU(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "abc", "0", "-1"} {
		if _, err := ParseCPU(bad); err == nil {
			t.Errorf("ParseCPU(%q) should fail", bad)
		}
	}
}

func TestLimitsWritesCPUMaxWhenSet(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"memory.max", "memory.swap.max", "cpu.max"} {
		os.WriteFile(filepath.Join(dir, name), []byte("max\n"), 0o644)
	}
	m := &Limits{Dir: dir, MaxBytes: 512 << 20, SwapBytes: -1, CPUQuota: 100000}
	if err := m.prepare(); err != nil {
		t.Fatal(err)
	}
	cpu, _ := os.ReadFile(filepath.Join(dir, "cpu.max"))
	if strings.TrimSpace(string(cpu)) != "100000 100000" {
		t.Errorf("cpu.max = %q", cpu)
	}
}
