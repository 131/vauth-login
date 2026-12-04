package vauthlogin

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLogoutClearsOnlyCurrentProfile(t *testing.T) {
	v := &Vauth{CacheDir: t.TempDir(), vaultAddr: "https://example.test", vaultToken: "fake-token", connected: true}
	neighbor := filepath.Join(v.CacheDir, "unrelated.creds")
	for _, file := range []string{neighbor, v.tokenCacheFile()} {
		if err := os.WriteFile(file, []byte("test fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Logout(); err != nil {
		t.Fatal(err)
	}
	if v.VAULT_TOKEN() != "" || v.connected {
		t.Fatal("logout retained its in-memory token or connection")
	}
	if _, err := os.Stat(v.tokenCacheFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("profile cache still exists: %v", err)
	}
	if _, err := os.Stat(neighbor); err != nil {
		t.Fatalf("unrelated cache removed: %v", err)
	}
	if err := v.Logout(); err != nil {
		t.Fatalf("missing cache must be a success: %v", err)
	}
}

func TestLogoutFailurePreservesSession(t *testing.T) {
	v := &Vauth{CacheDir: t.TempDir(), vaultAddr: "https://example.test", vaultToken: "fake-token", connected: true}
	if err := os.Mkdir(v.tokenCacheFile(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := v.Logout(); err == nil || v.VAULT_TOKEN() != "fake-token" || !v.connected {
		t.Fatal("failure must leave the session unchanged")
	}
}
