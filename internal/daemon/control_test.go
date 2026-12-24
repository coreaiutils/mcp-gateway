package daemon

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/server"
)

// startDaemonProcess runs a daemon in its own process, because Stop signals the whole process.
func startDaemonProcess(t *testing.T, sockPath string) (pid int, exited <-chan error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "serve", "--socket", sockPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	conn, err := waitForDaemonReady(t.Context(), ReadOnlySocketPath(sockPath), "", 10*time.Second, time.Second)
	if err != nil {
		t.Fatalf("daemon did not start: %v", err)
	}
	_ = conn.Close()
	return cmd.Process.Pid, done
}

func TestInspectAndStop(t *testing.T) {
	sockPath := filepath.Join(shortTempDir(t), "d.sock")
	if _, err := Inspect(t.Context(), sockPath); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Inspect before start: err = %v, want ErrNotRunning", err)
	}

	pid, exited := startDaemonProcess(t, sockPath)
	st, err := Inspect(t.Context(), sockPath)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if st.PID != pid || st.Version != server.ServerVersion || st.ProbeErr != nil {
		t.Fatalf("Inspect = %+v, want pid %d and version %s", st, pid, server.ServerVersion)
	}

	stopped, err := Stop(t.Context(), sockPath)
	if err != nil || stopped != pid {
		t.Fatalf("Stop = %d, %v, want %d", stopped, err, pid)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon still running after Stop returned")
	}
	if _, err := Stop(t.Context(), sockPath); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("second Stop: err = %v, want ErrNotRunning", err)
	}
}

// TestStopIgnoresStalePID covers a crash whose PID now belongs to an unrelated process.
func TestStopIgnoresStalePID(t *testing.T) {
	dir := shortTempDir(t)
	other := exec.Command("sleep", "30")
	if err := other.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- other.Wait() }()
	t.Cleanup(func() { _ = other.Process.Kill() })

	for name, content := range map[string]string{"daemon.lock": "", "daemon.pid": strconv.Itoa(other.Process.Pid)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if _, err := Stop(t.Context(), filepath.Join(dir, "d.sock")); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Stop: err = %v, want ErrNotRunning", err)
	}
	select {
	case <-exited:
		t.Fatal("Stop signalled an unrelated process")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestAutoStartRotatesLargeLog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int64
		rotated bool
	}{{"at the limit", maxLogBytes, false}, {"over the limit", maxLogBytes + 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortTempDir(t)
			logPath := filepath.Join(dir, "daemon.log")
			for path, size := range map[string]int64{logPath: tc.size, logPath + ".1": 1} {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(path, size); err != nil {
					t.Fatal(err)
				}
			}
			f, err := openDaemonLog(logPath)
			if err != nil {
				t.Fatalf("openDaemonLog: %v", err)
			}
			defer f.Close()

			wantCurrent, wantOld := tc.size, int64(1)
			if tc.rotated {
				wantCurrent, wantOld = 0, tc.size
			}
			for path, want := range map[string]int64{logPath: wantCurrent, logPath + ".1": wantOld} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				if info.Size() != want || info.Mode().Perm() != 0o600 {
					t.Errorf("%s: size %d mode %v, want %d and 0600", filepath.Base(path), info.Size(), info.Mode().Perm(), want)
				}
			}
		})
	}
}
