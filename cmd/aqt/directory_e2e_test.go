// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestSyncEmptyDirsAndModes covers first-class-directory behavior: an
// explicitly empty directory round-trips through clone and pull, a directory mode
// propagates, and removing an empty directory propagates as a removal.
func TestSyncEmptyDirsAndModes(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)

	if err := os.MkdirAll(filepath.Join(origin, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTree(t, origin, "data/f.txt", "hi")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(origin, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.sync(origin)

	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)
	if fi, err := os.Stat(filepath.Join(replica, "empty")); err != nil || !fi.IsDir() {
		t.Fatalf("empty directory did not clone: isDir=%v err=%v", err == nil && fi != nil && fi.IsDir(), err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(replica, "data"))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("directory mode did not propagate through clone: got %o want 700", fi.Mode().Perm())
		}
	}

	// A new empty directory on origin propagates to replica via push then pull.
	if err := os.MkdirAll(filepath.Join(origin, "later"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.sync(origin)
	h.sync(replica)
	if fi, err := os.Stat(filepath.Join(replica, "later")); err != nil || !fi.IsDir() {
		t.Fatalf("new empty directory did not propagate: err=%v", err)
	}

	// Removing the empty directory on origin removes it on replica.
	if err := os.Remove(filepath.Join(origin, "later")); err != nil {
		t.Fatal(err)
	}
	h.sync(origin)
	h.sync(replica)
	assertAbsent(t, replica, "later")
}

// TestSyncDirModeConflictSurfaces verifies that a directory whose
// mode diverged on both sides since the last sync is surfaced as a conflict (like a file
// conflict) rather than silently resolving local-wins, so a plain sync aborts and --force
// is required to take local.
func TestSyncDirModeConflictSurfaces(t *testing.T) {
	app := &application{ctx: context.Background()}
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits are not meaningful on Windows")
	}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	if err := os.MkdirAll(filepath.Join(origin, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTree(t, origin, "d/f.txt", "hi")
	h.sync(origin)

	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)

	// Both sides change d's mode away from the cloned base, to different values.
	if err := os.Chmod(filepath.Join(origin, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.sync(origin) // remote d is now 0700
	if err := os.Chmod(filepath.Join(replica, "d"), 0o750); err != nil {
		t.Fatal(err)
	}

	// A plain sync must refuse: d changed on both sides since base.
	if err := app.runSync(replica, syncOptions{}); !errors.Is(err, errConflictsRemain) {
		t.Fatalf("expected a directory-mode conflict to abort the sync, got %v", err)
	}

	// --force resolves it local-wins (0750) and completes.
	if err := app.runSync(replica, syncOptions{force: true}); err != nil {
		t.Fatalf("--force should resolve the dir conflict local-wins: %v", err)
	}
	fi, err := os.Stat(filepath.Join(replica, "d"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("--force should have kept local dir mode 750, got %o", fi.Mode().Perm())
	}
}

// TestSyncSubtreeDedupOnMove checks that moving a whole directory
// re-uploads no file-content packs, because the file chunks and the subtree's
// directory node are content-addressed and already on the server. Only the new root
// node (its child was renamed) is uploaded, so the pack count grows by at most one.
func TestSyncSubtreeDedupOnMove(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "lib/util.dat", bigContent())
	writeTree(t, origin, "lib/math.dat", bigContent()+"\ntrailing variation\n")
	h.sync(origin)
	before := h.countPacks()
	if before == 0 {
		t.Fatal("expected chunked files to have uploaded packs")
	}

	// Rename the directory. lib's node (its children unchanged) seals to the same id,
	// so it and its file chunks dedup; only the new root node is new.
	if err := os.Rename(filepath.Join(origin, "lib"), filepath.Join(origin, "vendor")); err != nil {
		t.Fatal(err)
	}
	h.sync(origin)
	after := h.countPacks()
	if after > before+1 {
		t.Fatalf("moving a directory uploaded %d new packs; subtree dedup did not hold (%d -> %d)", after-before, before, after)
	}

	// And the move still round-trips byte-for-byte through a fresh clone.
	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)
	assertTreeEqual(t, origin, replica)
	if got := readTree(t, replica, "vendor/util.dat"); got != bigContent() {
		t.Fatal("moved chunked file did not reconstruct from packs")
	}
	if strings.Contains(readTree(t, replica, "vendor/math.dat"), "trailing variation") == false {
		t.Fatal("moved second file did not reconstruct")
	}
}

// TestSyncDirCreatedOnBothSidesDeletesCleanly covers a directory two devices create
// independently. It converges with no plan action, so only the converged fold puts it
// in each base; without that, a later delete on one device is re-pushed by the other
// as a local add and the directory comes back empty everywhere.
func TestSyncDirCreatedOnBothSidesDeletesCleanly(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	h.sync(origin)
	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)

	writeTree(t, origin, "d/a", "from origin")
	h.sync(origin)
	writeTree(t, replica, "d/b", "from replica")
	h.sync(replica)
	h.sync(origin)

	if err := os.RemoveAll(filepath.Join(origin, "d")); err != nil {
		t.Fatal(err)
	}
	h.sync(origin)
	h.sync(replica)
	h.sync(origin)
	assertAbsent(t, replica, "d")
	assertAbsent(t, origin, "d")
}

// TestSyncDirWithEmptySubdirReplacedByFile covers a remote directory->file swap where
// the local directory still holds an empty tracked subdirectory. The file deletes run
// before the download; the subdirectory's removal must too, or the download cannot
// replace the non-empty directory and every sync fails the same way.
func TestSyncDirWithEmptySubdirReplacedByFile(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "d/f", "file")
	if err := os.MkdirAll(filepath.Join(origin, "d", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.sync(origin)
	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)

	if err := os.RemoveAll(filepath.Join(origin, "d")); err != nil {
		t.Fatal(err)
	}
	writeTree(t, origin, "d", "now a file")
	h.sync(origin)
	h.sync(replica)
	if got := readTree(t, replica, "d"); got != "now a file" {
		t.Fatalf("replica d = %q", got)
	}
}

// readOnlyDirReplicas syncs d/f and d/g from a 0555 d to a fresh replica, whose d
// lands read-only too.
func readOnlyDirReplicas(t *testing.T, h *e2eHarness) (origin, replica string) {
	t.Helper()
	if !supportsPOSIXPermissions {
		t.Skip("POSIX directory write permissions are not enforced on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root; permission bits do not apply")
	}
	origin = t.TempDir()
	h.init(origin)
	writeTree(t, origin, "d/f", "f")
	writeTree(t, origin, "d/g", "g")
	chmodTree(t, origin, "d", 0o555)
	h.sync(origin)
	replica = t.TempDir()
	h.clone(h.folderID(origin), replica)
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(origin, "d"), 0o755)
		_ = os.Chmod(filepath.Join(replica, "d"), 0o755)
	})
	return origin, replica
}

func chmodTree(t *testing.T, root, rel string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
		t.Fatal(err)
	}
}

func assertDirMode(t *testing.T, root, rel string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", rel, got, want)
	}
}

// A pull that makes a read-only directory writable and adds a file in it must
// write the file, even though the directory's new mode is applied after files land.
func TestSyncPullIntoDirBecomingWritable(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin, replica := readOnlyDirReplicas(t, h)

	chmodTree(t, origin, "d", 0o755)
	writeTree(t, origin, "d/new", "new")
	h.sync(origin)
	h.sync(replica)
	if got := readTree(t, replica, "d/new"); got != "new" {
		t.Fatalf("replica d/new = %q", got)
	}
	assertDirMode(t, replica, "d", 0o755)
}

// A directory that stays read-only still takes the pull's adds and deletes, and
// keeps its mode afterwards.
func TestSyncPullIntoDirStayingReadOnly(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin, replica := readOnlyDirReplicas(t, h)

	chmodTree(t, origin, "d", 0o755)
	writeTree(t, origin, "d/new", "new")
	if err := os.Remove(filepath.Join(origin, "d/g")); err != nil {
		t.Fatal(err)
	}
	chmodTree(t, origin, "d", 0o555)
	h.sync(origin)
	h.sync(replica)
	if got := readTree(t, replica, "d/new"); got != "new" {
		t.Fatalf("replica d/new = %q", got)
	}
	assertAbsent(t, replica, "d/g")
	assertDirMode(t, replica, "d", 0o555)
}

// A conflict inside a read-only directory keeps the remote side as a copy beside the
// file, though the copy is a new entry the directory's mode denies.
func TestSyncConflictCopyIntoReadOnlyDir(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin, replica := readOnlyDirReplicas(t, h)

	writeTree(t, origin, "d/f", "origin")
	h.sync(origin)
	writeTree(t, replica, "d/f", "replica")
	h.syncOpts(replica, syncOptions{conflicts: "copy"})
	copies := globConflicts(t, replica)
	if len(copies) != 1 || readTree(t, replica, copies[0]) != "origin" {
		t.Fatalf("conflict copies = %v, want one holding the remote file", copies)
	}
	assertDirMode(t, replica, "d", 0o555)
}

// A clean text merge inside a read-only directory lands, though the merged file
// replaces the old one through a new entry the directory's mode denies.
func TestSyncMergeIntoReadOnlyDir(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin, replica := readOnlyDirReplicas(t, h)
	writeTree(t, origin, "d/f", "one\ntwo\nthree\nfour\n")
	h.sync(origin)
	h.sync(replica)

	writeTree(t, origin, "d/f", "ONE\ntwo\nthree\nfour\n")
	h.sync(origin)
	writeTree(t, replica, "d/f", "one\ntwo\nthree\nFOUR\n")
	h.syncOpts(replica, syncOptions{conflicts: "merge"})
	if got, want := readTree(t, replica, "d/f"), "ONE\ntwo\nthree\nFOUR\n"; got != want {
		t.Fatalf("merged d/f = %q, want %q", got, want)
	}
	assertDirMode(t, replica, "d", 0o555)
}

// A pull killed while it holds a read-only directory writable must not have the next
// sync push that temporary mode to every device: the directory gets its mode back.
func TestSyncAfterKilledPullRestoresDirMode(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the aqt binary and kills it mid-sync")
	}
	exe, err := sharedAqtBinary()
	if err != nil {
		t.Fatal(err)
	}
	app := &application{ctx: context.Background()}
	var unlockedDir string
	var armed atomic.Bool
	stalled := make(chan struct{})
	var stallOnce sync.Once
	h := app.newE2EWithProxy(t, func(w http.ResponseWriter, r *http.Request, pass http.HandlerFunc) {
		if armed.Load() && strings.HasPrefix(r.URL.Path, "/v1/packs/") {
			if fi, err := os.Stat(unlockedDir); err == nil && fi.Mode().Perm()&0o200 != 0 {
				stallOnce.Do(func() { close(stalled) })
				<-r.Context().Done()
				return
			}
		}
		pass(w, r)
	})
	origin, replica := readOnlyDirReplicas(t, h)
	chmodTree(t, origin, "d", 0o755)
	if err := os.WriteFile(filepath.Join(origin, "d", "new"), randomBytes(t, 64<<10), 0o644); err != nil {
		t.Fatal(err)
	}
	chmodTree(t, origin, "d", 0o555)
	h.sync(origin)

	unlockedDir = filepath.Join(replica, "d")
	armed.Store(true)
	var out bytes.Buffer
	cmd := exec.Command(exe, "sync", replica)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case <-stalled:
		_ = cmd.Process.Kill()
		<-exited
	case err := <-exited:
		t.Fatalf("sync finished before it could be killed (%v):\n%s", err, out.String())
	}
	armed.Store(false)

	h.sync(replica)
	assertDirMode(t, replica, "d", 0o555)
	h.sync(origin)
	assertDirMode(t, origin, "d", 0o555)
}

// A symlink the pull replaces with a directory must not let the unlock reach the
// directory it points to, even when a sibling path already visited the symlink.
func TestUnlockParentsStopsAtSymlink(t *testing.T) {
	if !supportsPOSIXPermissions {
		t.Skip("POSIX directory write permissions are not enforced on Windows")
	}
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "sub"), 0o555); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	dirs := &writableDirs{modes: make(map[string]os.FileMode)}
	if err := unlockParents(root, []string{"link/a", "link/sub/f"}, dirs); err != nil {
		t.Fatal(err)
	}
	assertDirMode(t, outside, "sub", 0o555)
}

// A journal left by a killed pull is replayed later, after the user may have
// replaced a recorded directory's parent with a symlink. The replay must not
// follow it out of the root.
func TestUnlockedDirsReplayStopsAtSymlink(t *testing.T) {
	if !supportsPOSIXPermissions {
		t.Skip("POSIX directory write permissions are not enforced on Windows")
	}
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(outside, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".aqt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(root, unlockedDirsFile, map[string]os.FileMode{"a/b": os.ModeDir | 0o555, ".": os.ModeDir | 0o750}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "a")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := restoreUnlockedDirs(root); err != nil {
		t.Fatal(err)
	}
	assertDirMode(t, outside, "b", 0o755)
	assertDirMode(t, root, ".", 0o750)
}

// A journaled directory whose parent a later pull replaced with a file is gone, not
// an error: the replay must clear the journal rather than fail every sync after it.
func TestUnlockedDirsReplayClearsAfterParentBecameFile(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".aqt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeMarker(root, unlockedDirsFile, map[string]os.FileMode{"a/b": os.ModeDir | 0o555}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a"), []byte("now a file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreUnlockedDirs(root); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if m, err := loadMarker[map[string]os.FileMode](root, unlockedDirsFile); err != nil || m.Present {
		t.Fatalf("journal still present (%v) after the replay", err)
	}
}
