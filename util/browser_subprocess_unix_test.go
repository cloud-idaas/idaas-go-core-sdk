//go:build darwin || linux

package util

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Use a real, controlled opener process; no desktop browser is launched. Check
// that both successful and failing children are reaped and cannot echo a device
// short code into SDK logs. Linux/macOS process inspection needs no privileges.
func TestOpenBrowserRealChildIsReapedWithoutLoggingCode(t *testing.T) {
	ps, err := exec.LookPath("ps")
	if err != nil {
		t.Skip("requires local ps for child-process lifecycle observation")
	}
	for _, exitCode := range []string{"0", "17"} {
		t.Run("exit-"+exitCode, func(t *testing.T) {
			dir := t.TempDir()
			opener := "xdg-open"
			if runtime.GOOS == "darwin" {
				opener = "open"
			}
			script := "#!/bin/sh\numask 077\nprintf '%s\\n' \"$$\" > \"$IDAAS_TEST_OPENER_PID\"\nprintf '%s' \"$1\" > \"$IDAAS_TEST_OPENER_ARG\"\nprintf '%s' \"$1\" >&2\nexit \"$IDAAS_TEST_OPENER_EXIT\"\n"
			if os.WriteFile(filepath.Join(dir, opener), []byte(script), 0o700) != nil {
				t.Fatal("cannot create controlled opener")
			}
			pidFile, argFile := filepath.Join(dir, "child.pid"), filepath.Join(dir, "child.arg")
			t.Setenv("PATH", dir)
			t.Setenv("IDAAS_TEST_OPENER_PID", pidFile)
			t.Setenv("IDAAS_TEST_OPENER_ARG", argFile)
			t.Setenv("IDAAS_TEST_OPENER_EXIT", exitCode)
			var output bytes.Buffer
			original := log.Writer()
			log.SetOutput(&output)
			t.Cleanup(func() { log.SetOutput(original) })
			const code = "LOCAL-DEVICE-CODE-ONLY-9287"
			rawURL := "https://local-opener.invalid/device?user_code=" + code
			if e := OpenBrowser(rawURL); e != nil {
				t.Fatal("controlled opener did not start")
			}
			deadline := time.Now().Add(3 * time.Second)
			pid := 0
			for time.Now().Before(deadline) {
				data, _ := os.ReadFile(pidFile)
				pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
				arg, _ := os.ReadFile(argFile)
				if pid > 0 && string(arg) == rawURL {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if pid <= 0 {
				t.Fatal("did not observe the actual child process")
			}
			// Reap a broken implementation's child on failure, so the regression
			// itself does not leave zombies in a long-running test process.
			t.Cleanup(func() {
				var status syscall.WaitStatus
				_, _ = syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
			})
			arg, _ := os.ReadFile(argFile)
			if string(arg) != rawURL {
				t.Fatal("opener did not receive the exact verification URI")
			}
			for {
				_, e := exec.Command(ps, "-p", strconv.Itoa(pid), "-o", "stat=").Output()
				if e != nil {
					break // The OS no longer has this child, including no zombie.
				}
				if time.Now().After(deadline) {
					t.Fatal("SDK left an exited browser opener process unreaped")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if strings.Contains(output.String(), code) || strings.Contains(output.String(), "user_code=") {
				t.Fatal("browser child stderr leaked a device short code into SDK logging")
			}
		})
	}
}
