// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/folderstate"
	"github.com/aquitano/aqt-sync/internal/identity"
	"github.com/aquitano/aqt-sync/internal/server"
)

// snapshotServerData copies the server's data directory (SQLite db, packs, blobs),
// modeling the backup a rolled-back server is later restored from.
func (h *e2eHarness) snapshotServerData() string {
	h.t.Helper()
	dst := h.t.TempDir()
	err := filepath.WalkDir(h.dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(h.dataDir, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyRegularFile(p, target)
	})
	if err != nil {
		h.t.Fatalf("snapshot server data: %v", err)
	}
	return dst
}

// restoreServer brings up a server on an earlier data-directory snapshot and points
// the profile at it — the client-visible shape of a restore from backup.
func (h *e2eHarness) restoreServer(dataDir string) {
	h.t.Helper()
	store, err := server.OpenStore(dataDir)
	if err != nil {
		h.t.Fatalf("open restored store: %v", err)
	}
	h.t.Cleanup(func() { _ = store.Close() })
	ts := httptest.NewServer(server.NewWithConfig(store, server.Config{}).Router())
	h.t.Cleanup(ts.Close)
	prof, err := identity.Load(identity.DefaultProfile)
	if err != nil {
		h.t.Fatalf("load profile: %v", err)
	}
	prof.Server = ts.URL
	if err := identity.Save(prof); err != nil {
		h.t.Fatalf("save profile: %v", err)
	}
	h.url, h.dataDir = ts.URL, dataDir
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// A hostile server does not have to report an older version to roll a folder back: it
// can store an old sealed root again under a new version. The version guard passes
// that, and without the counter sealed in the root the sync would read the old state
// as remote changes and delete everything written since.
func TestSyncRefusesAReplayedRootUnderANewVersion(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "keep.txt", "v1")
	h.sync(origin)

	st, err := folderstate.LoadState(origin)
	if err != nil {
		t.Fatal(err)
	}
	old, err := h.store.GetResource(st.ID, st.Account)
	if err != nil {
		t.Fatal(err)
	}
	writeTree(t, origin, "newer.txt", "written after the replayed state")
	h.sync(origin)
	h.sync(origin) // a sync with nothing to do must keep the recorded counter

	if _, version, err := h.store.PutResource(st.Account, api.ClientCapability, api.PutResourceRequest{
		ID: st.ID, Visibility: old.Visibility, Blob: old.Blob, EncryptedMeta: old.EncryptedMeta,
		WrappedKey: old.WrappedKey, MinClient: old.MinClient,
	}); err != nil || version <= st.RemoteVersion {
		t.Fatalf("replaying the old root as version %d: %v", version, err)
	}

	if err := app.runSync(origin, syncOptions{}); !errors.Is(err, errRollback) {
		t.Fatalf("sync against a replayed root = %v, want errRollback", err)
	}
	if got := readTree(t, origin, "newer.txt"); got != "written after the replayed state" {
		t.Fatalf("refused sync still touched local files: %q", got)
	}

	h.syncOpts(origin, syncOptions{acceptRollback: true, force: true})
	h.sync(origin)
	if got := readTree(t, origin, "newer.txt"); got != "written after the replayed state" {
		t.Fatalf("newer.txt lost after the forced reconcile: %q", got)
	}
}

// TestSyncRefusesServerRollback covers the freshness guard on the chunked path: a
// server restored from a backup reports an older version, and treating that as
// remote changes would delete files created after the backup. The sync must refuse;
// --accept-rollback reconciles from scratch, so the one-sided difference surfaces
// as a conflict instead of a silent delete, and --force resolves it local-wins.
func TestSyncRefusesServerRollback(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "keep.txt", "v1")
	h.sync(origin)

	backup := h.snapshotServerData()
	writeTree(t, origin, "newer.txt", "written after the backup")
	h.sync(origin)
	replica := t.TempDir()
	h.clone(h.folderID(origin), replica)

	h.restoreServer(backup)

	if err := app.runSync(origin, syncOptions{}); !errors.Is(err, errRollback) {
		t.Fatalf("sync against a rolled-back server = %v, want errRollback", err)
	}
	if got := readTree(t, origin, "newer.txt"); got != "written after the backup" {
		t.Fatalf("refused sync still touched local files: %q", got)
	}

	if err := app.runSync(origin, syncOptions{acceptRollback: true}); !errors.Is(err, errConflictsRemain) {
		t.Fatalf("accepted rollback = %v, want errConflictsRemain", err)
	}
	if got := readTree(t, origin, "newer.txt"); got != "written after the backup" {
		t.Fatalf("accepted rollback deleted a newer local file: %q", got)
	}

	writeTree(t, origin, "later.txt", "written after the restore")
	h.syncOpts(origin, syncOptions{acceptRollback: true, force: true})
	// The replacement has the version and the counter the replica already synced, so
	// only the root hash tells it that this is a different history.
	if err := app.runSync(replica, syncOptions{}); !errors.Is(err, errRollback) {
		t.Fatalf("replica sync after the restore = %v, want errRollback", err)
	}
	h.sync(origin) // the forced push re-pinned the version; plain syncs work again
	if got := readTree(t, origin, "keep.txt"); got != "v1" {
		t.Fatalf("keep.txt corrupted: %q", got)
	}
	if got := readTree(t, origin, "newer.txt"); got != "written after the backup" {
		t.Fatalf("newer.txt lost after the forced reconcile: %q", got)
	}
}

// State carrying no version pin cannot detect a rollback, so it is refused rather
// than synced with the guard silently off.
func TestRollbackGuardRefusesUnpinnedState(t *testing.T) {
	app := &application{ctx: context.Background()}
	h := app.newE2E(t)
	origin := t.TempDir()
	h.init(origin)
	writeTree(t, origin, "keep.txt", "v1")
	h.sync(origin)

	st, err := folderstate.LoadState(origin)
	if err != nil {
		t.Fatal(err)
	}
	st.RemoteVersion = 0
	if err := folderstate.SaveState(origin, st); err != nil {
		t.Fatal(err)
	}

	err = app.runSync(origin, syncOptions{})
	if err == nil || !strings.Contains(err.Error(), "records no synced server version") {
		t.Fatalf("sync of unpinned state = %v, want a refusal", err)
	}

	// A negative pin is equally unusable: every server version would read as an
	// advance, so the guard could never trip.
	st.RemoteVersion = -1
	if err := folderstate.SaveState(origin, st); err != nil {
		t.Fatal(err)
	}
	err = app.runSync(origin, syncOptions{})
	if err == nil || !strings.Contains(err.Error(), "records no synced server version") {
		t.Fatalf("sync of a negative pin = %v, want a refusal", err)
	}
}
