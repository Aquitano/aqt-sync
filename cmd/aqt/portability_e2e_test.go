// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aquitano/aqt-sync/internal/crypto"
	"github.com/aquitano/aqt-sync/internal/syncengine"
)

// requireCaseSensitiveFS skips a test that must author case-twin paths, which a
// case-insensitive filesystem cannot hold in the first place.
func requireCaseSensitiveFS(t *testing.T) {
	t.Helper()
	if syncengine.CaseInsensitiveDir(t.TempDir()) {
		t.Skip("filesystem folds case; twins cannot be created here")
	}
}

// Two paths differing only by case are legal here but collapse into one file on a
// case-insensitive clone, whose next sync then uploads the survivor's bytes under
// both names. The push is where the trap is armed, so the push is what refuses.
func TestSyncRefusesCaseCollidingPush(t *testing.T) {
	app := &application{ctx: context.Background()}
	requireCaseSensitiveFS(t)
	h := app.newE2E(t)
	dir := t.TempDir()
	h.init(dir)
	writeTree(t, dir, "Notes.md", "upper")
	writeTree(t, dir, "notes.md", "lower")

	err := app.runSync(dir, syncOptions{})
	if err == nil || !strings.Contains(err.Error(), "case-colliding") {
		t.Fatalf("push of case twins: %v", err)
	}

	// Nothing was committed; resolving the twin lets the folder sync clean.
	removeTree(t, dir, "notes.md")
	h.sync(dir)
	replica := t.TempDir()
	h.clone(h.folderID(dir), replica)
	if got := readTree(t, replica, "Notes.md"); got != "upper" {
		t.Fatalf("Notes.md = %q after resolution", got)
	}
	assertAbsent(t, replica, "notes.md")
}

func TestDownloadsRefuseCaseTwinsOnFoldingFS(t *testing.T) {
	t.Setenv("AQT_TEST_CASE_INSENSITIVE", "1")
	entries := []syncengine.Entry{{Path: "A.txt"}, {Path: "a.txt"}}
	_, err := runDownloadsFrom(func(string) ([]byte, error) { return nil, nil }, t.TempDir(), entries, nil)
	if err == nil || !strings.Contains(err.Error(), "case-colliding") {
		t.Fatalf("materializing case twins on a folding filesystem: %v", err)
	}
}

// Win32 drops trailing dots and spaces, so notes. is notes on Windows. A rename to
// notes. from Linux reached a Windows device as a download of notes. plus a delete
// of notes: the download landed on notes, the delete removed it, and the next sync
// pushed that loss everywhere. The Windows device must refuse and keep the file.
func TestWindowsRefusesTrailingDotRename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux device here must create notes., which Windows cannot")
	}
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	windows := func(on string) {
		t.Setenv("AQT_TEST_WINDOWS_NAMES", on)
	}
	dir := t.TempDir()
	h.init(dir)
	writeTree(t, dir, "notes", "keep")
	h.sync(dir)
	replica := t.TempDir()
	h.clone(h.folderID(dir), replica)

	if err := os.Rename(filepath.Join(dir, "notes"), filepath.Join(dir, "notes.")); err != nil {
		t.Fatal(err)
	}
	h.sync(dir)

	windows("1")
	err := app.runSync(replica, syncOptions{})
	if err == nil || !strings.Contains(err.Error(), "notes.") {
		t.Fatalf("Windows sync of a rename to notes.: %v", err)
	}
	if got := readTree(t, replica, "notes"); got != "keep" {
		t.Fatalf("notes = %q after the refused sync", got)
	}

	// A name Windows can hold lets the refused device sync clean.
	windows("")
	if err := os.Rename(filepath.Join(dir, "notes."), filepath.Join(dir, "notes.md")); err != nil {
		t.Fatal(err)
	}
	h.sync(dir)
	windows("1")
	h.sync(replica)
	if got := readTree(t, replica, "notes.md"); got != "keep" {
		t.Fatalf("notes.md = %q after resolution", got)
	}
	assertAbsent(t, replica, "notes")
}

// On Windows a remote notes. resolves to a local directory notes, and one holding
// ignored files turns the download into a conflict. Copy mode then resolved it
// local-wins before any name check: it wrote a copy and deleted notes. from the
// server. Linux cannot alias the two names, so the ignored directory here takes the
// literal remote name notes. to produce the same clash.
func TestWindowsRefusesTrailingDotBeforeConflictCopy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux device here must create notes., which Windows cannot")
	}
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	dir := t.TempDir()
	h.init(dir)
	h.sync(dir)
	replica := t.TempDir()
	h.clone(h.folderID(dir), replica)
	writeTree(t, replica, ".aqtignore", "notes./\n")
	writeTree(t, replica, "notes./cache", "ignored")
	h.sync(replica)

	writeTree(t, dir, "notes.", "linux")
	h.sync(dir)

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	err := app.runSync(replica, syncOptions{conflicts: "copy"})
	if err == nil || !strings.Contains(err.Error(), "notes.") {
		t.Fatalf("Windows sync of a remote notes. beside an ignored directory: %v", err)
	}

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "")
	h.sync(dir)
	if got := readTree(t, dir, "notes."); got != "linux" {
		t.Fatalf("notes. = %q on the server after the refused sync", got)
	}
}

// Windows 11 stores nul.txt as a plain file, so a Windows scan can hold one. Once
// pushed, every Windows device would refuse the remote tree, this one included,
// and a local rename could no longer reach the server to clear it.
func TestWindowsRefusesUnsafeLocalName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 10 opens the NUL device for nul.txt, so the file cannot be created here")
	}
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	dir := t.TempDir()
	h.init(dir)
	h.sync(dir)

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	writeTree(t, dir, "nul.txt", "win11")
	err := app.runSync(dir, syncOptions{})
	if err == nil || !strings.Contains(err.Error(), "nul.txt") {
		t.Fatalf("Windows sync of a local nul.txt: %v", err)
	}
	if err := os.Rename(filepath.Join(dir, "nul.txt"), filepath.Join(dir, "null.txt")); err != nil {
		t.Fatal(err)
	}
	h.sync(dir)

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "")
	replica := t.TempDir()
	h.clone(h.folderID(dir), replica)
	if got := readTree(t, replica, "null.txt"); got != "win11" {
		t.Fatalf("null.txt = %q after the rename", got)
	}
	assertAbsent(t, replica, "nul.txt")
}

// Every Windows clone must refuse notes., not only one into a case-folding
// directory: a per-directory case-sensitive folder still lands it as notes.
func TestWindowsCloneRefusesTrailingDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Linux device here must create notes., which Windows cannot")
	}
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	dir := t.TempDir()
	h.init(dir)
	writeTree(t, dir, "notes.", "linux")
	h.sync(dir)
	id := h.folderID(dir)
	link := app.shareFolder(t, id, "", linkPolicy{})

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	for _, tc := range []struct{ name, ref string }{{"owner clone", id}, {"shared clone", link}} {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "clone")
			err := app.runClone(tc.ref, dest, false, "")
			if err == nil || !strings.Contains(err.Error(), "notes.") {
				t.Fatalf("Windows clone of notes.: %v", err)
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("refused clone left a destination: %v", err)
			}
		})
	}
}

// A case-sensitive Windows directory stores Notes.md beside notes.md, so Windows
// names alone must not refuse case twins there.
func TestWindowsCaseSensitiveDirKeepsCaseTwins(t *testing.T) {
	app := &application{ctx: context.Background()}
	requireCaseSensitiveFS(t)
	h := app.newE2E(t)
	cl, prof, err := app.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	mk, err := app.unlockMaster(prof)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Wipe()
	ck, err := crypto.GenerateContentKey()
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Wipe()
	conv := crypto.DeriveConvergenceKey(mk)
	defer conv.Wipe()
	twin := func(p, content string) syncengine.Entry {
		return syncengine.Entry{Path: p, Mode: 0o644, Size: int64(len(content)), Hash: contentHash(content), Inline: []byte(content)}
	}
	m := syncengine.Manifest{Version: syncengine.TreeManifestVersion, Entries: []syncengine.Entry{
		twin("Notes.md", "upper"), twin("notes.md", "lower"),
	}}
	res, err := app.createFolder(cl, conv, m, ck, mk, "case-twins")
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	replica := t.TempDir()
	h.clone(res.ID, replica)
	h.sync(replica)
	if got := readTree(t, replica, "Notes.md") + readTree(t, replica, "notes.md"); got != "upperlower" {
		t.Fatalf("case twins after a Windows sync = %q", got)
	}
}

// A single remote notes. would land as notes on Windows, and that device's next
// scan would push the rename to every other device.
func TestWindowsRefusesTrailingDotsAndSpaces(t *testing.T) {
	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	for _, p := range []string{"notes.", "notes ", "dir./x", "dir /x"} {
		if err := refuseWindowsNames([]syncengine.Entry{{Path: p}}, nil); err == nil {
			t.Errorf("%q was not refused", p)
		}
	}
	for _, p := range []string{".hidden", "v1.2", " lead"} {
		if err := refuseWindowsNames([]syncengine.Entry{{Path: p}}, nil); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

// Win32 maps CON, NUL, COM1 and the like to devices, with or without an extension
// on Windows 10, so a file by that name never lands in the folder.
func TestWindowsRefusesDeviceNames(t *testing.T) {
	t.Setenv("AQT_TEST_WINDOWS_NAMES", "1")
	for _, p := range []string{"CON", "nul.txt", "Lpt9.tar.gz", "com¹", "prn .md", "aux/x"} {
		if err := refuseWindowsNames([]syncengine.Entry{{Path: p}}, nil); err == nil {
			t.Errorf("%q was not refused", p)
		}
	}
	for _, p := range []string{"console", "com10", "nullable.txt", "con-fig", "x/lpt"} {
		if err := refuseWindowsNames([]syncengine.Entry{{Path: p}}, nil); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

// A filesystem that cannot create symlinks (Windows without Developer Mode) gets
// the rest of the folder, skips the links with a warning, and — critically — does
// not read their absence as a local delete to push: a capable device must still
// see them.
func TestSymlinksDegradeWithoutSupport(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "a.txt", "v1")
	if err := os.Symlink("a.txt", filepath.Join(origin, "link")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	h.sync(origin)

	t.Setenv("AQT_TEST_NO_SYMLINKS", "1")
	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)
	if _, err := os.Lstat(filepath.Join(replica, "link")); !os.IsNotExist(err) {
		t.Fatalf("link materialized despite unsupported filesystem: %v", err)
	}
	if got := readTree(t, replica, "a.txt"); got != "v1" {
		t.Fatalf("clone dropped regular files along with the link: %q", got)
	}
	// A round-trip sync from the linkless device must not delete the link remotely.
	writeTree(t, replica, "b.txt", "from replica")
	h.sync(replica)

	t.Setenv("AQT_TEST_NO_SYMLINKS", "")
	other := t.TempDir()
	h.clone(h.folderID(origin), other)
	target, err := os.Readlink(filepath.Join(other, "link"))
	if err != nil || target != "a.txt" {
		t.Fatalf("link lost from the server after a linkless device synced: %v %q", err, target)
	}
	if got := readTree(t, other, "b.txt"); got != "from replica" {
		t.Fatalf("replica's edit did not propagate: %q", got)
	}
}

// Shared clones and subtree pulls must check directory names across the whole
// manifest, including empty directories that never enter a file download batch.
func TestFolderDownloadsRefuseCaseCollidingDirectories(t *testing.T) {
	app := &application{ctx: context.Background()}
	app.newE2E(t)
	cl, prof, err := app.authedClient()
	if err != nil {
		t.Fatal(err)
	}
	mk, err := app.unlockMaster(prof)
	if err != nil {
		t.Fatal(err)
	}
	defer mk.Wipe()
	ck, err := crypto.GenerateContentKey()
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Wipe()
	conv := crypto.DeriveConvergenceKey(mk)
	defer conv.Wipe()
	// Build a remote tree directly, independent of the test machine's filesystem.
	m := syncengine.Manifest{Version: syncengine.TreeManifestVersion, Dirs: []syncengine.DirEntry{
		{Path: "parent", Mode: 0o755}, {Path: "parent/A", Mode: 0o755}, {Path: "parent/a", Mode: 0o755},
	}}
	res, err := app.createFolder(cl, conv, m, ck, mk, "case-twins")
	if err != nil {
		t.Fatal(err)
	}
	link := app.shareFolder(t, res.ID, "", linkPolicy{})
	t.Setenv("AQT_TEST_CASE_INSENSITIVE", "1")
	for _, tc := range []struct {
		name, ref string
		subtree   bool
	}{
		{"owner clone", res.ID, false}, {"shared clone", link, false},
		{"owner subtree", "aqt://" + res.ID + "/parent", true}, {"shared subtree", link + "/parent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "download")
			var err error
			if tc.subtree {
				err = app.runPull(tc.ref, dest, "", false, false)
			} else {
				err = app.runClone(tc.ref, dest, false, "")
			}
			if err == nil || !strings.Contains(err.Error(), "case-colliding") {
				t.Fatalf("download: %v", err)
			}
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("failed download left a destination: %v", err)
			}
		})
	}
}
