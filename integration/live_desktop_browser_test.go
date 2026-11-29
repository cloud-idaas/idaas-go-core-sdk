//go:build integration

package integration

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// The host explicitly invokes the public helper. The human provider itself does
// not automatically open browsers. A separate desktop observation must confirm
// the real page; this test only verifies launch and reaping of the native opener.
func TestLiveDesktopBrowserLaunch(t *testing.T) {
	skipIfIntegrationDisabled(t)
	if os.Getenv("IDAAS_IT_DESKTOP_BROWSER") != "on" || runtime.GOOS != "darwin" {
		t.Skip("explicit macOS desktop browser test required")
	}
	cfg := loadConfig(t, "client_secret_basic")
	u, err := url.Parse(cfg.IssuerEndpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		t.Fatal("valid HTTPS issuer is required")
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment, u.User = "/login/device", "", "", "", nil
	if util.OpenBrowser(u.String()) != nil {
		t.Fatal("native browser launch failed; raw error withheld")
	}
	t.Log("DESKTOP_STAGE=native_opener_started_without_short_code")
	deadline := time.Now().Add(5 * time.Second)
	for {
		output, e := exec.Command("ps", "-axo", "ppid=,comm=").Output()
		if e != nil {
			t.Fatal("could not inspect native opener lifecycle")
		}
		present := false
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == strconv.Itoa(os.Getpid()) && strings.Trim(filepath.Base(fields[1]), "()") == "open" {
				present = true
			}
		}
		if !present {
			t.Log("DESKTOP_STAGE=native_opener_reaped")
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("native opener did not settle within its lifecycle budget")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
