// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/client"
	"github.com/aquitano/aqt-sync/internal/crypto"
	"github.com/aquitano/aqt-sync/internal/folderstate"
	"github.com/aquitano/aqt-sync/internal/identity"
	"github.com/aquitano/aqt-sync/internal/syncengine"
)

// tuiCtx is the TUI's connection to the world: profile, API client, unlocked
// master key, and the tracked folder it was opened in (root == "" when outside
// one — the resources and snapshots panels still work account-wide).
type tuiCtx struct {
	app *application

	prof     *identity.Profile
	cl       *client.Client
	mk       crypto.MasterKey
	unlocked bool
	root     string
	exe      string // this binary, re-executed for mutating actions
}

// --- messages ---

type tuiUnlockResultMsg struct {
	mk  crypto.MasterKey
	err error
	// cacheWarn reports a session-cache failure. It cannot be written to stderr:
	// the alt screen is up and the renderer owns the tty, so it rides back to
	// Update and becomes a toast.
	cacheWarn error
}

// tuiLocalMsg is the offline half of the files panel: working tree vs base,
// plus any conflict copies a previous `sync --conflicts=copy` left on disk.
type tuiLocalMsg struct {
	seq       int
	changes   changeSet
	conflicts []string
	skipped   []syncengine.SkippedPath
	err       error
}

// tuiRemoteMsg is the server half: version freshness plus, when the folder key
// allows it, the entry-level incoming diff.
type tuiRemoteMsg struct {
	seq       int
	state     incomingState
	version   int
	folder    folderstate.State
	incoming  changeSet
	conflicts []string
	err       error
}

func (r tuiRemoteMsg) needsRefreshAfterEdit() bool {
	if r.version == 0 {
		return r.err == nil // supersede an in-flight check, but don't retry an offline server on every edit
	}
	// A clean comparison can hide remote edits that a new .aqtignore rule exposes.
	return r.state != incomingRollback && r.version != r.folder.BaseVersion
}

type tuiResourcesMsg struct {
	rows []lsRow
	err  error
}

type tuiSnapshotsMsg struct {
	seq  int
	rows []snapshotRow
	err  error
}

type tuiDevicesMsg struct {
	devices []api.Device
	err     error
}

type tuiAgentMsg struct {
	running bool
	pid     int
}

type tuiDiffMsg struct {
	snapshotID string
	result     comparison
	err        error
}

// tuiCompareMsg carries the working-tree-versus-current-remote comparison, the same
// result `aqt diff --against=remote` reports.
type tuiCompareMsg struct {
	result comparison
	err    error
}

type tuiCopiedMsg struct {
	ref   string
	kind  string
	ok    bool
	err   error
	retry tea.Cmd
}

type tuiPublicLinkError struct {
	Stage string
	Err   error
}

func (e *tuiPublicLinkError) Error() string {
	return "build public link (" + e.Stage + "): " + e.Err.Error()
}
func (e *tuiPublicLinkError) Unwrap() error { return e.Err }

type tuiFsEventMsg struct{}
type tuiFsSettledMsg struct{ seq int }
type tuiFolderChangedMsg struct{ seq int }

// --- loaders (each runs in its own goroutine via tea.Cmd) ---

func (c *tuiCtx) unlockCmd(passphrase string) tea.Cmd {
	prof := c.prof
	return func() tea.Msg {
		mk, err := prof.Unlock(passphrase)
		if err != nil {
			return tuiUnlockResultMsg{err: err}
		}
		// The unlock itself succeeded; a failed cache only means the next action
		// subprocess would prompt, which it cannot — so it has to be visible.
		if err := identity.SaveSession(prof.Name, mk, sessionTTL(prof)); err != nil {
			return tuiUnlockResultMsg{mk: mk, cacheWarn: err}
		}
		return tuiUnlockResultMsg{mk: mk}
	}
}

type tuiStatusScan struct {
	base, local syncengine.Manifest
	conflicts   []string
}

// Each refresh shares one lazy scan. Local results never wait for the server,
// and a remote-only refresh needs the scan only when the server is ahead.
func (c *tuiCtx) statusCmds(seq int, cached *folderstate.State) (local, remote tea.Cmd) {
	root, profile := c.root, c.app.profile
	scan := sync.OnceValues(func() (tuiStatusScan, error) {
		base, present, err := folderstate.ReadBase(root, profile)
		if err != nil {
			return tuiStatusScan{}, err
		}
		if !present {
			return tuiStatusScan{}, errSyncNoBase
		}
		s := tuiStatusScan{base: base}
		s.local, err = syncengine.ScanReusingWithPaths(root, &base, false, func(path string) {
			if strings.Contains(path, ".conflict-") {
				s.conflicts = append(s.conflicts, path)
			}
		})
		return s, err
	})
	local = func() tea.Msg {
		if cached != nil {
			if current, err := folderstate.LoadState(root); err != nil || current != *cached {
				return tuiFolderChangedMsg{seq}
			}
		}
		s, err := scan()
		if err != nil {
			return tuiLocalMsg{seq: seq, err: err}
		}
		return tuiLocalMsg{
			seq: seq, skipped: s.local.Skipped,
			changes:   newChangeSet(syncengine.Diff(s.base, s.local)),
			conflicts: s.conflicts,
		}
	}
	return local, c.remoteStatusCmd(seq, scan)
}

func (c *tuiCtx) remoteStatusCmd(seq int, scan func() (tuiStatusScan, error)) tea.Cmd {
	ctx := *c
	return func() tea.Msg {
		st, err := folderstate.LoadState(ctx.root)
		if err != nil {
			return tuiRemoteMsg{seq: seq, err: fmt.Errorf("cannot read folder state: %w", err)}
		}
		msg := tuiRemoteMsg{seq: seq, folder: st}
		res, err := ctx.cl.GetResource(st.ID)
		if err != nil {
			msg.err = err
			return msg
		}
		msg.version = res.Version
		msg.state = remoteFreshness(st, res.Version)
		switch msg.state {
		case incomingRollback, incomingCurrent:
			return msg
		}
		s, err := scan()
		base, local := s.base, s.local
		var remote syncengine.Manifest
		if err == nil {
			remote, err = remoteManifest(ctx.cl, res, ctx.mk, base)
		}
		if err != nil {
			msg.err = fmt.Errorf("cannot compare incoming changes: %w", err)
			return msg
		}
		msg.incoming = incomingChanges(base, remote, local.Ignored)
		msg.state = incomingFileState(msg.incoming)
		if msg.state == incomingAhead {
			// Two edits to the same file may have converged. Only the planner
			// can distinguish that from an actual conflict.
			plan, planErr := (syncengine.SyncPolicy{}).Plan(ctx.root, local, &base, remote)
			msg.conflicts, msg.err = plan.Conflicts, planErr
		}
		return msg
	}
}

// tuiRemoteErrNote compresses a failed server check into the short status-panel
// freshness line.
func tuiRemoteErrNote(err error) string {
	switch {
	case errors.Is(err, client.ErrNotFound):
		return "resource not found"
	case errors.Is(err, client.ErrUnauthorized):
		return "login required"
	case isNetworkError(err):
		return "offline"
	default:
		return "server check failed"
	}
}

func (c *tuiCtx) resourcesCmd() tea.Cmd {
	ctx := *c
	return func() tea.Msg {
		rows, err := collectResources(ctx.cl, ctx.mk)
		return tuiResourcesMsg{rows: rows, err: err}
	}
}

// snapshotsCmd lists snapshots — scoped to the tracked folder's resource when
// inside one, account-wide otherwise.
func (c *tuiCtx) snapshotsCmd(seq int) tea.Cmd {
	ctx := *c
	return func() tea.Msg {
		resourceID := ""
		if ctx.root != "" {
			st, err := folderstate.LoadState(ctx.root)
			if err != nil {
				return tuiSnapshotsMsg{seq: seq, err: err}
			}
			resourceID = st.ID
		}
		snaps, err := ctx.cl.ListSnapshots(resourceID)
		if err != nil {
			return tuiSnapshotsMsg{seq: seq, err: err}
		}
		return tuiSnapshotsMsg{seq: seq, rows: snapshotRows(snaps, ctx.mk)}
	}
}

func (c *tuiCtx) devicesCmd() tea.Cmd {
	cl, currentID := c.cl, c.prof.DeviceID
	return func() tea.Msg {
		devs, err := cl.ListDevices()
		for i := range devs {
			devs[i].Current = devs[i].ID == currentID
		}
		return tuiDevicesMsg{devices: devs, err: err}
	}
}

func (c *tuiCtx) agentStatusCmd() tea.Cmd {
	root := c.root
	return func() tea.Msg {
		pid, ok := readLockPID(controlPath(root, agentPIDFile))
		running := ok && processAlive(pid) && looksLikeAqtProcess(pid)
		return tuiAgentMsg{running: running, pid: pid}
	}
}

// diffCmd computes what changed between a snapshot and the live resource, the
// same metadata-only walk `aqt snapshot diff` does.
func (c *tuiCtx) diffCmd(snapshotID string) tea.Cmd {
	app := c.app

	ctx := *c
	return func() tea.Msg {
		result, err := app.computeSnapshotDiff(ctx.cl, ctx.mk, snapshotID, "")
		return tuiDiffMsg{snapshotID: snapshotID, result: result, err: err}
	}
}

// compareCmd compares the working tree with the current remote, the read-only
// comparison `aqt diff --against=remote` reports. It runs in process on the
// already-unlocked key, so it never prompts while the renderer owns the tty.
func (c *tuiCtx) compareCmd() tea.Cmd {
	app := c.app

	ctx := *c
	return func() tea.Msg {
		res, err := folderResource(ctx.cl, ctx.root)
		if err != nil {
			return tuiCompareMsg{err: err}
		}
		result, err := app.computeRemoteComparison(ctx.cl, ctx.mk, ctx.root, res)
		return tuiCompareMsg{result: result, err: err}
	}
}

// copyRefCmd puts the resource's ref on the clipboard: the private aqt:// form,
// or the full fragment link for a public resource (rebuilt from the owner's
// wrapped key — the fragment never exists server-side).
func (c *tuiCtx) copyRefCmd(row lsRow) tea.Cmd {
	ctx := *c
	return func() tea.Msg {
		retry := ctx.copyRefCmd(row)
		if row.Visibility != string(api.Public) {
			ref := "aqt://" + row.ID
			return tuiCopiedMsg{ref: ref, kind: "private ref", ok: copyToClipboard(ref), retry: retry}
		}
		res, err := ctx.cl.GetResource(row.ID)
		if err != nil {
			return tuiCopiedMsg{kind: "public link", err: &tuiPublicLinkError{Stage: "fetch resource", Err: err}, retry: retry}
		}
		if res.WrappedKey == nil {
			return tuiCopiedMsg{kind: "public link", err: &tuiPublicLinkError{Stage: "recover key", Err: errors.New("resource has no owner-wrapped key")}, retry: retry}
		}
		ck, err := crypto.UnwrapKey(*res.WrappedKey, [crypto.KeySize]byte(ctx.mk))
		if err != nil {
			return tuiCopiedMsg{kind: "public link", err: &tuiPublicLinkError{Stage: "unwrap key", Err: err}, retry: retry}
		}
		defer ck.Wipe()
		ref, err := buildRef(ctx.prof.Server, row.ID, api.Public, ck, "")
		if err != nil {
			return tuiCopiedMsg{kind: "public link", err: &tuiPublicLinkError{Stage: "encode link", Err: err}, retry: retry}
		}
		return tuiCopiedMsg{ref: ref, kind: "public link", ok: copyToClipboard(ref), retry: retry}
	}
}

// tuiWaitFs turns the tree watcher's channel into a message; the model
// re-subscribes after each event.
func tuiWaitFs(events <-chan struct{}) tea.Cmd {
	return func() tea.Msg {
		if _, ok := <-events; !ok {
			return nil
		}
		return tuiFsEventMsg{}
	}
}
