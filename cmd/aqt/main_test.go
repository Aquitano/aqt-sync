// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aquitano/aqt-sync/internal/identity"
)

// realHome and packageDir are HOME and the working directory before TestMain
// replaces them.
var (
	realHome   = os.Getenv("HOME")
	packageDir string
)

// TestMain forces the keychain off for the e2e suite so it exercises the
// machine-bound file fallback and never reaches the real OS keychain — which on a
// locked CI keychain (notably headless macOS) would block the `security` call.
// Config and node-cache paths are pointed at a throwaway directory so tests never
// read or write the developer's real profiles, sessions, contacts, or cache. Keep
// all three UserConfigDir inputs set: Windows reads AppData, Linux reads
// XDG_CONFIG_HOME, and macOS derives its path from HOME.
func TestMain(m *testing.M) {
	_ = os.Setenv("AQT_NO_KEYCHAIN", "1")
	testRoot, err := os.MkdirTemp("", "aqt-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create isolated test root: %v\n", err)
		os.Exit(1)
	}
	_ = os.Setenv("AppData", testRoot)
	_ = os.Setenv("XDG_CONFIG_HOME", filepath.Join(testRoot, ".config"))
	_ = os.Setenv("HOME", testRoot)
	_ = os.Setenv("AQT_NODE_CACHE_DIR", filepath.Join(testRoot, "nodecache"))
	// The tests start in testRoot, because Go's test cache records the modification
	// time of a directory a test changes back to. Every checkout renews that of the
	// package directory, so its cached results would never be reused in CI.
	// Fuzzing has to stay there: it reads and writes testdata/fuzz relative to it.
	flag.Parse()
	packageDir, err = os.Getwd()
	_, noTestdata := os.Stat("testdata")
	if err == nil && noTestdata != nil && flag.Lookup("test.fuzz").Value.String() == "" {
		err = os.Chdir(testRoot)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "enter isolated test root: %v\n", err)
		os.Exit(1)
	}
	// Shuffling from here instead of with -shuffle keeps the package's result
	// cacheable. An explicit -shuffle, off or a seed to replay, still wins.
	explicit := false
	flag.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "test.shuffle" })
	if !explicit {
		_ = flag.Set("test.shuffle", "on")
	}
	code := m.Run()
	_ = os.Chdir(packageDir) // Windows cannot delete the working directory
	_ = os.RemoveAll(testRoot)
	if sharedAqtDir != "" {
		_ = os.RemoveAll(sharedAqtDir)
	}
	os.Exit(code)
}

// isolateConfigEnv points os.UserConfigDir at base on every supported platform.
// Tests that need to switch identities mid-test must also switch AppData on Windows.
func isolateConfigEnv(t *testing.T, base string) {
	t.Helper()
	t.Setenv("AppData", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, ".config"))
	t.Setenv("HOME", base)
}

// chdir is t.Chdir without opening the old directory, which would put its whole
// listing into the test cache key. Unlike t.Chdir it does not refuse t.Parallel.
func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func TestAccountLifecycleCommandsAreExplicit(t *testing.T) {
	app := &application{ctx: context.Background()}
	root := app.rootCmd()
	for _, name := range []string{"signup", "login", "lock", "logout"} {
		cmd, _, err := root.Find([]string{name})
		if err != nil || cmd == root || cmd.Name() != name {
			t.Fatalf("command %q missing: %v", name, err)
		}
	}
	if err := validateSessionTTL(-time.Second); err == nil {
		t.Fatal("negative login TTL was accepted")
	}
	// A sub-second TTL truncates to 0 seconds on disk, which means "no expiry" --
	// the opposite of the caller's intent, so it must be rejected.
	if err := validateSessionTTL(500 * time.Millisecond); err == nil {
		t.Fatal("sub-second login TTL was accepted")
	}
	if err := validateSessionTTL(0); err != nil {
		t.Fatalf("zero TTL (no expiry) must be valid: %v", err)
	}
	if err := validateSessionTTL(time.Second); err != nil {
		t.Fatalf("1s TTL must be valid: %v", err)
	}
}

// The TTL a profile recorded at signup/login is authoritative, including an explicit
// zero ("cache until lock or logout"). Zero is dropped from the JSON by omitempty, so
// the round-trip is what pins that an absent field reads back as that same zero.
func TestSessionTTLRoundTripsExplicitZero(t *testing.T) {
	isolateConfigEnv(t, t.TempDir())

	if got := sessionTTL(nil); got != defaultSessionTTL {
		t.Fatalf("sessionTTL(nil) = %v, want the flag default %v", got, defaultSessionTTL)
	}
	for _, secs := range []int64{0, 900} {
		if err := identity.Save(&identity.Profile{
			Name: identity.DefaultProfile, Server: "https://one.example", SessionTTLSeconds: secs,
		}); err != nil {
			t.Fatal(err)
		}
		prof, err := identity.Load(identity.DefaultProfile)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := sessionTTL(prof), time.Duration(secs)*time.Second; got != want {
			t.Errorf("sessionTTL after a round-trip of %ds = %v, want %v", secs, got, want)
		}
	}
}

func TestCommandInvocationsKeepTheirOwnFlags(t *testing.T) {
	first := &application{ctx: context.Background()}
	h := first.newE2E(t)
	second := &application{ctx: context.Background()}
	firstCmd, secondCmd := first.rootCmd(), second.rootCmd()

	const override = "http://127.0.0.1:12345"
	firstOut := captureStdout(t, func() {
		runCmd(t, firstCmd, "whoami", "--json", "--server", override)
	})
	var account map[string]string
	if err := json.Unmarshal([]byte(firstOut), &account); err != nil || account["server"] != override {
		t.Fatalf("first command = %q, err = %v", firstOut, err)
	}
	secondOut := captureStdout(t, func() { runCmd(t, secondCmd, "whoami") })
	if json.Valid([]byte(secondOut)) || !strings.Contains(secondOut, h.url) {
		t.Fatalf("second command did not use its own output mode and server: %q", secondOut)
	}
}

// A local file error satisfies net.Error via its Timeout method; it must exit 1
// (generic), not 5 (retryable network), or cron retries a permanent failure forever.
func TestExitCodeLocalFileErrorIsNotNetwork(t *testing.T) {
	_, err := os.Open(filepath.Join(t.TempDir(), "missing"))
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) {
		t.Fatalf("test setup: %T is not a PathError", err)
	}
	if got := exitCode(err); got != 1 {
		t.Errorf("exitCode(missing-file error) = %d, want 1", got)
	}
	if got := exitCode(fmt.Errorf("push: %w", err)); got != 1 {
		t.Errorf("exitCode(wrapped missing-file error) = %d, want 1", got)
	}
}
