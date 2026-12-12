// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"testing"
)

// Before the CRLF fix, every rule in a CRLF .aqtignore kept its \r and matched
// nothing, so the files it named were synced. Upgrading makes the rules match. That
// must stop syncing those files on the upgraded device, not delete them on a device
// still running the old client. A first syncs with a CRLF rule file that names
// nothing, which is how the old client read any CRLF file, then switches to one that
// names secrets.env. B still scans with the rules it had, like the old client.
func TestCRLFIgnoreUpgradeKeepsFilesOnOldClients(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, ".aqtignore", "#\r\n")
	writeTree(t, a, "secrets.env", "API_KEY=1")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)

	writeTree(t, a, ".aqtignore", "secrets.env\r\n")
	h.sync(a)
	h.sync(b)
	if got := readTree(t, b, "secrets.env"); got != "API_KEY=1" {
		t.Fatalf("B's secrets.env = %q after A started ignoring it", got)
	}
}

// A rule added on A for a path already synced stops syncing it on A. B scans before
// it pulls the new .aqtignore, so the path must survive there and on the server.
func TestNewIgnoreRuleKeepsTrackedPathElsewhere(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, "media/clip.bin", "v1")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)

	writeTree(t, a, ".aqtignore", "media/\n")
	h.sync(a)
	h.sync(b)
	if got := readTree(t, b, "media/clip.bin"); got != "v1" {
		t.Fatalf("B's media/clip.bin = %q after A ignored media/", got)
	}
	c := t.TempDir()
	h.clone(h.folderID(a), c)
	if got := readTree(t, c, "media/clip.bin"); got != "v1" {
		t.Fatalf("server's media/clip.bin = %q after A ignored media/", got)
	}
}

func TestCompareImplicitParentOfIgnoredFile(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	root := t.TempDir()
	h.init(root)
	writeTree(t, root, "d/file", "ignored")
	h.sync(root)

	writeTree(t, root, ".aqtignore", "/d/file\n")
	removeTree(t, root, "d/file")
	removeTree(t, root, "d")
	h.sync(root)
	if got := app.mustCompare(t, root, nil); !strings.Contains(got, "D  d/") {
		t.Fatalf("remote comparison lost the parent of an ignored file:\n%s", got)
	}
}

// A device that ignores a synced path keeps its own copy. An edit and a delete from a
// device that still syncs the path change the server and never the ignoring device's
// file.
func TestIgnoredPathKeepsLocalCopyAgainstRemoteChanges(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, "edited.env", "A's edited.env")
	writeTree(t, a, "deleted.env", "A's deleted.env")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)
	writeTree(t, b, "edited.env", "B's edit")
	removeTree(t, b, "deleted.env")
	h.sync(b)

	writeTree(t, a, ".aqtignore", "*.env\n")
	h.sync(a)
	for _, name := range []string{"edited.env", "deleted.env"} {
		if got, want := readTree(t, a, name), "A's "+name; got != want {
			t.Fatalf("A's ignored %s = %q, want %q", name, got, want)
		}
	}
	c := t.TempDir()
	h.clone(h.folderID(a), c)
	if got := readTree(t, c, "edited.env"); got != "B's edit" {
		t.Fatalf("server's edited.env = %q, want B's edit", got)
	}
	assertAbsent(t, c, "deleted.env")
}

// A device that ignores a synced d/f keeps it when another device replaces d with a
// file. The kept file is content in the way of that download, so the clash resolves
// as it does for any untracked content instead of failing every sync.
func TestIgnoredPathInDirReplacedByFileResolvesAsClash(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, "d/f", "A's f")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)
	writeTree(t, a, ".aqtignore", "f\n")
	h.sync(a)

	removeTree(t, b, "d/f")
	removeTree(t, b, "d")
	writeTree(t, b, "d", "B's file")
	h.sync(b)

	h.syncOpts(a, syncOptions{conflicts: "copy"})
	if got := readTree(t, a, "d/f"); got != "A's f" {
		t.Fatalf("A's ignored d/f = %q", got)
	}
	copies := globConflicts(t, a)
	if len(copies) != 1 || readTree(t, a, copies[0]) != "B's file" {
		t.Fatalf("conflict copies = %v, want one holding B's file", copies)
	}
	h.sync(a)
}

// Deleting a directory this device ignores is its own change. A later pull that
// removes an unrelated file must not recreate it.
func TestDeletedIgnoredDirStaysDeletedAcrossPulls(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, "media/clip.bin", "v1")
	writeTree(t, a, "notes.txt", "n")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)
	writeTree(t, a, ".aqtignore", "media/\n")
	h.sync(a)
	removeTree(t, a, "media/clip.bin")
	removeTree(t, a, "media")

	removeTree(t, b, "notes.txt")
	h.sync(b)
	h.sync(a)
	assertAbsent(t, a, "media")
}

// Status lists what a sync would pull. A sync never pulls a path this device ignores,
// so remote edits and deletes of one are not incoming.
func TestStatusLeavesIgnoredPathsOutOfIncoming(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	a := t.TempDir()
	h.init(a)
	writeTree(t, a, "edited.env", "v1")
	writeTree(t, a, "deleted.env", "v1")
	writeTree(t, a, "notes.txt", "v1")
	h.sync(a)
	b := t.TempDir()
	h.clone(h.folderID(a), b)
	writeTree(t, b, "edited.env", "B's edit")
	removeTree(t, b, "deleted.env")
	writeTree(t, b, "notes.txt", "B's edit")
	h.sync(b)

	writeTree(t, a, ".aqtignore", "*.env\n")
	out := captureStdout(t, func() { app.mustStatus(t, a) })
	if !strings.Contains(out, "incoming: 1 to pull (1 modified)") || strings.Contains(out, "edited.env") || strings.Contains(out, "deleted.env") {
		t.Fatalf("incoming status should list only notes.txt, got:\n%s", out)
	}
}
