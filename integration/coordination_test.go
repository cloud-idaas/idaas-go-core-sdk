//go:build integration

package integration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// writeCoordinationStage publishes only fixed, credential-free stage names.
// Exclusive creation requires a fresh private control directory for every run.
func writeCoordinationStage(dir, name string) error {
	switch name {
	case "initial.ready", "new.ready", "uri-first.rejected.ready", "uri-cooldown.rejected.ready",
		"issuer-first.rejected.ready", "issuer-cooldown.rejected.ready":
	default:
		return errors.New("unsupported coordination stage")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("coordination directory must be private")
	}
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return file.Close()
}

func TestCoordinationStageSignals(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"initial.ready", "new.ready", "uri-first.rejected.ready",
		"uri-cooldown.rejected.ready", "issuer-first.rejected.ready", "issuer-cooldown.rejected.ready"} {
		t.Run(name, func(t *testing.T) {
			if err := writeCoordinationStage(dir, name); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 0 {
				t.Fatal("stage must be an empty private file")
			}
			if err := writeCoordinationStage(dir, name); !os.IsExist(err) {
				t.Fatal("stale stage must not be reused")
			}
		})
	}
}

func TestCoordinationStageRejectsUnsafeTargets(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../initial.ready", filepath.Join(dir, "new.ready"), "token.jwt"} {
		if err := writeCoordinationStage(dir, name); err == nil {
			t.Fatal("non-stage file name was accepted")
		}
	}
	if err := writeCoordinationStage(filepath.Join(dir, "missing"), "initial.ready"); err == nil {
		t.Fatal("missing control directory was accepted")
	}
	public := filepath.Join(dir, "public")
	if err := os.Mkdir(public, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeCoordinationStage(public, "initial.ready"); err == nil {
		t.Fatal("non-private control directory was accepted")
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeCoordinationStage(target, "initial.ready"); err == nil {
		t.Fatal("regular file was accepted as a control directory")
	}
	if err := os.Symlink(target, filepath.Join(dir, "initial.ready")); err != nil {
		t.Fatal(err)
	}
	if err := writeCoordinationStage(dir, "initial.ready"); !os.IsExist(err) {
		t.Fatal("existing symlink was followed")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "unchanged" {
		t.Fatal("existing target was modified")
	}
}
