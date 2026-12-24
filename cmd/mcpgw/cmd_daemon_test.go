package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubprocessDaemonStatusAndStop(t *testing.T) {
	bin := buildTestBinary(t)
	dir, err := os.MkdirTemp("", "mcpgw-ctl-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "d.sock")

	status := func() (report daemonStatusReport, exitCode int) {
		t.Helper()
		cmd := exec.Command(bin, "daemon", "status", "--json", "--socket", sockPath)
		out, _ := cmd.Output()
		if err := json.Unmarshal(out, &report); err != nil {
			t.Fatalf("status output %q: %v", out, err)
		}
		return report, cmd.ProcessState.ExitCode()
	}
	stop := func() string {
		t.Helper()
		out, err := exec.Command(bin, "daemon", "stop", "--socket", sockPath).Output()
		if err != nil {
			t.Fatalf("stop: %v", err)
		}
		return strings.TrimSpace(string(out))
	}

	if report, code := status(); report.Running || code != 1 {
		t.Fatalf("status before start = %+v, exit %d", report, code)
	}
	if got := stop(); got != "not running" {
		t.Fatalf("stop before start = %q", got)
	}

	serve := exec.Command(bin, "serve", "--manifest", writeTempMockManifest(t, dir), "--transport", "uds", "--socket", sockPath)
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = serve.Wait() }()
	t.Cleanup(func() { _ = serve.Process.Kill() })
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "daemon.pid")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not start")
		}
	}

	report, code := status()
	if code != 0 || !report.Running || report.PID != serve.Process.Pid || report.Version == "" || report.Version != report.InstalledVersion {
		t.Fatalf("status = %+v, exit %d, want pid %d and the installed version", report, code, serve.Process.Pid)
	}
	if got := stop(); !strings.HasPrefix(got, "stopped, pid ") {
		t.Fatalf("stop = %q", got)
	}
	if report, code := status(); report.Running || code != 1 {
		t.Fatalf("status after stop = %+v, exit %d", report, code)
	}
}
