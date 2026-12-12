// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/aquitano/aqt-sync/internal/cliutil"
)

func (m *tuiModel) statusVerdict() (string, lipgloss.Style) {
	files := &m.panels[tuiPanelFiles]
	switch {
	case files.loading:
		return "… checking files", tuiStyleDim
	case files.err != nil:
		return "! local scan failed", tuiStyleErr
	case len(m.skipped) > 0:
		return fmt.Sprintf("! %d unreadable", len(m.skipped)), tuiStyleErr
	case m.remote.state == incomingRollback:
		return "! older server version", tuiStyleErr
	case len(m.remote.conflicts) == 1:
		return "! 1 sync conflict", tuiStyleConflict
	case len(m.remote.conflicts) > 1:
		return fmt.Sprintf("! %d sync conflicts", len(m.remote.conflicts)), tuiStyleConflict
	case len(m.conflicts) == 1:
		return "! 1 conflict copy", tuiStyleConflict
	case len(m.conflicts) > 1:
		return fmt.Sprintf("! %d conflict copies", len(m.conflicts)), tuiStyleConflict
	case m.remote.err != nil:
		return "! " + tuiRemoteErrNote(m.remote.err), tuiStyleErr
	}

	var changes []string
	if n := m.local.total(); n > 0 {
		changes = append(changes, fmt.Sprintf("%d local", n))
	}
	if n := m.remote.incoming.total(); n > 0 {
		changes = append(changes, fmt.Sprintf("%d incoming", n))
	} else if m.remote.state == incomingAhead {
		changes = append(changes, "server ahead")
	}
	if len(changes) != 0 {
		return "● " + strings.Join(changes, " · "), tuiStyleMod
	}
	if m.remote.state != incomingCurrent {
		return "… checking server", tuiStyleDim
	}
	return "✓ in sync", tuiStyleAdd
}

func (m *tuiModel) lastSync() string {
	if m.remote.folder.LastFullSync == 0 {
		return "unknown"
	}
	return cliutil.FormatUnix(m.remote.folder.LastFullSync)
}

// Snapshots retain the server's version. Even a recent one says nothing
// about edits made on this machine since its last sync.
func (m *tuiModel) recoveryLabel() string {
	files, snaps := &m.panels[tuiPanelFiles], &m.panels[tuiPanelSnapshots]
	switch {
	case files.loading:
		return "Checking local changes"
	case files.err != nil || len(m.skipped) > 0:
		return "Local changes unknown"
	case m.local.total() > 0:
		return "Unsynced local changes"
	case m.remote.err != nil || m.remote.state == incomingRollback:
		return "Server copy unconfirmed"
	case m.remote.version == 0:
		return "Checking server"
	case snaps.loading:
		return "Checking snapshots"
	case snaps.err != nil:
		return "Snapshot check failed"
	}
	for _, snap := range m.snaps {
		if snap.ResourceID == m.remote.folder.ID && snap.Version == m.remote.version {
			return fmt.Sprintf("Snapshot of server v%d", snap.Version)
		}
	}
	return fmt.Sprintf("Server v%d, no snapshot", m.remote.version)
}

func (m *tuiModel) rebuildStatusPanel() {
	var rows []tuiRow
	if m.ctx.root != "" {
		verdict, style := m.statusVerdict()
		rows = []tuiRow{
			{body: verdict, bodyStyle: style, tag: "account"},
			{body: "Last sync " + m.lastSync(), bodyStyle: tuiStyleDim, header: true},
			{body: m.recoveryLabel(), bodyStyle: tuiStyleDim, header: true},
			{body: tuiAbbrevHome(m.ctx.root), bodyStyle: tuiStyleTitle, header: true},
		}
	} else {
		rows = []tuiRow{
			{body: "No tracked folder", bodyStyle: tuiStyleTitle, tag: "account"},
			{body: "Use aqt init to track one", bodyStyle: tuiStyleDim, header: true},
			{body: m.ctx.prof.Email, bodyStyle: tuiStyleDim, header: true},
		}
	}
	m.panels[tuiPanelStatus].list.setRows(rows)
}

func (m *tuiModel) folderDetail() string {
	var b strings.Builder
	verdict, style := m.statusVerdict()
	b.WriteString(style.Render(verdict) + "\n\n")
	b.WriteString(tuiField("folder", tuiAbbrevHome(m.ctx.root)))
	if id := m.remote.folder.ID; id != "" {
		b.WriteString(tuiField("ref", "aqt://"+id))
	}
	b.WriteString(tuiField("last 2-way", m.lastSync()))
	switch {
	case m.remote.err != nil:
		if m.remote.state == incomingAhead {
			b.WriteString(tuiField("incoming", fmt.Sprintf("server v%d, last seen v%d", m.remote.version, m.remote.folder.RemoteVersion)))
		}
		b.WriteString(tuiField("server", tuiStyleErr.Render(m.remote.err.Error())))
	case m.remote.state == incomingRollback:
		b.WriteString(tuiField("server", fmt.Sprintf("v%d, previously v%d", m.remote.version, m.remote.folder.RemoteVersion)))
	case m.remote.version > 0:
		b.WriteString(tuiField("server", fmt.Sprintf("v%d", m.remote.version)))
	default:
		b.WriteString(tuiField("server", "checking…"))
	}
	agent := "stopped"
	if m.agent.running {
		agent = fmt.Sprintf("running (pid %d)", m.agent.pid)
	}
	b.WriteString(tuiField("watch agent", agent))
	b.WriteString(tuiField("recovery", m.recoveryLabel()))
	if err := m.panels[tuiPanelFiles].err; err != nil {
		b.WriteString("\n" + tuiStyleErr.Render(err.Error()) + "\n")
	}
	b.WriteString("\n" + tuiStyleDim.Render("Snapshots and checkpoints save the server version. Sync first to include local changes."))
	return b.String()
}
