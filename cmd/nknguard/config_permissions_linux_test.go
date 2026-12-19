package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Viper-Boss/nknguard/internal/config"
)

func TestConfigPrivateCreateReplaceAndMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	check := func(want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("expected %o, got %v, error %v", want, info, err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := writeConfig(globals{configPath: path}, config.Default(), ""); err != nil {
			t.Fatal(err)
		}
		check(0o600)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := secureExistingConfig(path); err != nil {
		t.Fatal(err)
	}
	check(0o600)
	if got, err := os.ReadFile(path); err != nil || string(got) != string(data) {
		t.Fatal("changed contents")
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := secureExistingConfig(path); err != nil {
		t.Fatal(err)
	}
	check(0o400)
}

func TestConfigPermissionsIgnoreLinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("managed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := secureExistingConfig(path + ".link"); err == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Link(path, path+".hard"); err != nil {
		t.Fatal(err)
	}
	if err := secureExistingConfig(path + ".hard"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatal("modified link target")
	}
}
