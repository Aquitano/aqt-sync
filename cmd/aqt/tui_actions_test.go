// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/aquitano/aqt-sync/internal/api"
)

func tuiRequestArgs(t *testing.T, cmd tea.Cmd) []string {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected command")
	}
	req, ok := cmd().(tuiExecRequestMsg)
	if !ok {
		t.Fatalf("command produced %T, want tuiExecRequestMsg", cmd())
	}
	return req.sub
}

func menuCommand(t *testing.T, menu *tuiMenu, want string) tea.Cmd {
	t.Helper()
	for _, option := range menu.options {
		if option.key == want {
			return option.command()
		}
	}
	t.Fatalf("menu %q has no %q option", menu.title, want)
	return nil
}

// The actions menu is the only definition of a panel's key mapping, so every
// entry has to answer to its own key with the same kind of action the menu
// promises. The key goes through handleKey, not handleActionKey, because the
// navigation keys (j/k, g/G, r) are matched first and would shadow an entry that
// advertised one of them. Nested menus dispatch through tuiMenu.Update, which
// consumes its own cursor keys the same way.
func TestTUIPanelActionKeysComeFromTheMenu(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	for _, panel := range []tuiPanelID{tuiPanelStatus, tuiPanelFiles, tuiPanelSnapshots, tuiPanelResources} {
		m.setFocus(panel)
		for _, option := range m.panelActions() {
			if option.key == "" {
				t.Fatalf("%s option %q has no key", m.panel().title, option.label)
			}
			m.dialog = nil
			_, cmd := m.handleKey(key(option.key))
			if (m.dialog != nil) != (option.dialog != nil) || (m.dialog == nil && cmd == nil) {
				t.Fatalf("%s key %q resolved to dialog=%T cmd=%v, want the menu's %T",
					m.panel().title, option.key, m.dialog, cmd != nil, option.dialog)
			}
			if nested, ok := option.dialog.(*tuiMenu); ok {
				assertMenuKeysSelect(t, m.panel().title+" > "+option.label, nested)
			}
		}
	}
}

func assertMenuKeysSelect(t *testing.T, path string, menu *tuiMenu) {
	t.Helper()
	for _, option := range menu.options {
		if option.key == "" {
			continue
		}
		fresh := &tuiMenu{title: menu.title, options: menu.options}
		cmd, done := fresh.Update(key(option.key))
		if !done || cmd == nil {
			t.Fatalf("%s key %q did not select %q (done=%v cmd=%v)", path, option.key, option.label, done, cmd != nil)
		}
		if nested, ok := option.dialog.(*tuiMenu); ok {
			assertMenuKeysSelect(t, path+" > "+option.label, nested)
		}
	}
}

// hasActions answers the footer without building any dialog, so it has to stay
// equal to what panelActions would actually return in every state that can empty
// a panel: no tracked folder, and an empty snapshot or resource list.
func TestTUIHasActionsMatchesPanelActions(t *testing.T) {
	app := &application{ctx: context.Background()}
	panels := []tuiPanelID{tuiPanelStatus, tuiPanelFiles, tuiPanelSnapshots, tuiPanelResources}
	for _, root := range []string{"/tmp/vault", ""} {
		for _, empty := range []bool{false, true} {
			m := app.testModel(t)
			m.ctx.root = root
			if empty {
				m.snaps, m.resources = nil, nil
			}
			m.rebuildAll()
			for _, panel := range panels {
				m.setFocus(panel)
				if got, want := m.hasActions(), len(m.panelActions()) > 0; got != want {
					t.Fatalf("%s hasActions = %v with root=%q empty=%v, but panelActions has %d",
						m.panel().title, got, root, empty, len(m.panelActions()))
				}
			}
		}
	}
}

func TestTUIIssue92SingleKeyActions(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)

	m.setFocus(tuiPanelFiles)
	_, cmd := m.handleKey(key("p"))
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "sync /tmp/vault --dry-run" {
		t.Fatalf("preview args = %q", got)
	}
	_, cmd = m.handleKey(key("u"))
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "sync /tmp/vault --push-only" {
		t.Fatalf("push-only args = %q", got)
	}
	_, cmd = m.handleKey(key("d"))
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "sync /tmp/vault --pull-only" {
		t.Fatalf("pull-only args = %q", got)
	}

	m.setFocus(tuiPanelStatus)
	m.handleKey(key("u"))
	if _, ok := m.dialog.(*tuiInput); !ok {
		t.Fatalf("status u opened %T, want push path input", m.dialog)
	}

	m.dialog = nil
	m.devices = []api.Device{{ID: "dev-2", Name: "laptop"}, {ID: "dev-1", Name: "current", Current: true}}
	m.handleKey(key("d"))
	devices, ok := m.dialog.(*tuiMenu)
	if !ok || menuKeys(devices) != "1,2" {
		t.Fatalf("device action opened %#v", m.dialog)
	}
	openConfirm := menuCommand(t, devices, "2")().(tuiOpenDialogMsg)
	confirm := openConfirm.dialog.(*tuiConfirm)
	if !strings.Contains(confirm.body, "current device") {
		t.Fatalf("self-revoke warning missing: %q", confirm.body)
	}
	if got := strings.Join(tuiRequestArgs(t, confirm.confirm), " "); got != "devices rm dev-1 --yes" {
		t.Fatalf("device revoke args = %q", got)
	}
}

func TestTUIIssue92ResourceActions(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	m.setFocus(tuiPanelResources)
	res := *m.selectedResource()

	grant := grantDialog(res).(*tuiInput)
	grant.input.SetValue("bob@example.com")
	cmd, done := grant.Update(key("enter"))
	if !done {
		t.Fatal("grant input did not close")
	}
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "share r1 --with bob@example.com" {
		t.Fatalf("grant args = %q", got)
	}

	expiryMsg := menuCommand(t, m.shareDialog(res).(*tuiMenu), "e")().(tuiOpenDialogMsg)
	expiry := expiryMsg.dialog.(*tuiInput)
	expiry.input.SetValue("90m")
	cmd, done = expiry.Update(key("enter"))
	if !done {
		t.Fatal("expiry input did not close")
	}
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "share r1 --expire 90m" {
		t.Fatalf("custom expiry args = %q", got)
	}

	cascade := deleteResourceWithSnapshotsDialog(res).(*tuiConfirm)
	if got := strings.Join(tuiRequestArgs(t, cascade.confirm), " "); got != "rm r1 --with-snapshots --yes" {
		t.Fatalf("cascade delete args = %q", got)
	}

	auto := res
	auto.AutoSnapshot = true
	if got := strings.Join(tuiRequestArgs(t, autoSnapshotCmd(auto)), " "); got != "snapshot auto --id r1 --off" {
		t.Fatalf("auto snapshot args = %q", got)
	}

	m.panels[tuiPanelResources].list.end()
	folderMenu := m.resourcesActions()
	keys := make([]string, 0, len(folderMenu))
	for _, option := range folderMenu {
		keys = append(keys, option.key)
	}
	if got := strings.Join(keys, ","); !strings.Contains(got, "c,C") {
		t.Fatalf("folder menu lacks clone/adopt: %q", got)
	}
}

// A revoke from the TUI rotates the key, which on a public resource also makes it
// private, and re-wraps it for some grantees and not others. The CLI decides all of
// that, so the confirmation has to show the plan its dry run printed, and only a dry
// run that succeeded may lead to the real revoke.
func TestTUIRevokeConfirmsTheDryRunPlan(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	m.setFocus(tuiPanelResources)
	m.panels[tuiPanelResources].list.move(1)
	res := *m.selectedResource()

	revoke := func(exit int, plan ...string) *tuiConfirm {
		t.Helper()
		in := revokeGrantDialog(res).(*tuiInput)
		in.input.SetValue("bob@example.com")
		cmd, _ := in.Update(key("enter"))
		req := cmd().(tuiExecRequestMsg)
		if got := strings.Join(req.sub, " "); got != "unshare r2 --with bob@example.com --dry-run" {
			t.Fatalf("the revoke starts with %q, want its dry run", got)
		}
		m.Update(req)
		for _, line := range plan {
			m.Update(tuiExecOutMsg{line: line})
		}
		_, done := m.Update(tuiExecDoneMsg{exit: exit})
		for _, cmd := range done().(tea.BatchMsg) {
			if opened, ok := cmd().(tuiOpenDialogMsg); ok {
				return opened.dialog.(*tuiConfirm)
			}
		}
		return nil
	}
	plan := []string{
		"revoking bob@example.com's access to deploy.log (r2) rotates its key and makes it private: every link ever issued for it stops working",
		"the new key will be re-wrapped for:",
		"  carol@example.com (SHA256:abc)",
	}
	confirm := revoke(0, plan...)
	if confirm == nil {
		t.Fatal("a successful dry run opened no confirmation")
	}
	if confirm.body != strings.Join(plan, "\n") {
		t.Fatalf("the confirmation shows %q, want the dry run's plan", confirm.body)
	}
	if got := strings.Join(tuiRequestArgs(t, confirm.confirm), " "); got != "unshare r2 --with bob@example.com --yes" {
		t.Fatalf("confirming runs %q", got)
	}
	if revoke(1, "error: no grant for bob@example.com on aqt://r2") != nil {
		t.Fatal("a failed dry run opened a confirmation")
	}
}

func TestTUIIssue92SnapshotActions(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	m.setFocus(tuiPanelSnapshots)
	snap := *m.selectedSnapshot()
	if got := menuKeys(&tuiMenu{options: m.snapshotsActions()}); got != "n,d,a,o,P,f,R,x" {
		t.Fatalf("snapshot actions = %q", got)
	}

	restore := snapshotRestoreOutDialog(snap).(*tuiInput)
	restore.input.SetValue("/tmp/restored")
	cmd, done := restore.Update(key("enter"))
	if !done {
		t.Fatal("restore input did not close")
	}
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "restore s1 --out /tmp/restored" {
		t.Fatalf("side-by-side restore args = %q", got)
	}

	filterMenu := snapshotListFiltersDialog(snap).(*tuiMenu)
	if got := menuKeys(filterMenu); got != "l,s,b" {
		t.Fatalf("snapshot filter menu = %q", got)
	}
	retentionMenu := snapshotRetentionDialog(snap).(*tuiMenu)
	if got := menuKeys(retentionMenu); got != "n,o" {
		t.Fatalf("snapshot retention menu = %q", got)
	}
}

func TestTUIIssue92AccountMenu(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	m.setFocus(tuiPanelStatus)
	if got := menuKeys(&tuiMenu{options: m.statusActions()}); got != "u,i,c,h,o,U,d" {
		t.Fatalf("account actions = %q", got)
	}

	cloneFirst := m.cloneDialog().(*tuiInput)
	cloneFirst.input.SetValue("aqt://folder")
	cmd, done := cloneFirst.Update(key("enter"))
	if !done {
		t.Fatal("clone ref input did not close")
	}
	next := cmd().(tuiOpenDialogMsg).dialog.(*tuiInput)
	next.input.SetValue("/tmp/clone")
	cmd, done = next.Update(key("enter"))
	if !done {
		t.Fatal("clone destination input did not close")
	}
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "clone aqt://folder /tmp/clone" {
		t.Fatalf("clone args = %q", got)
	}

	adopt := tuiCloneDestinationDialog("aqt://folder", true, tuiRequestExec).(*tuiInput)
	adopt.input.SetValue("/tmp/existing")
	cmd, _ = adopt.Update(key("enter"))
	if got := strings.Join(tuiRequestArgs(t, cmd), " "); got != "clone aqt://folder /tmp/existing --adopt" {
		t.Fatalf("adopt args = %q", got)
	}

	// init answers its .git question with a flag; faking "n" over stdin would leave
	// the child prompting on a terminal the TUI owns.
	initDialog := m.initDialog().(*tuiInput)
	initDialog.input.SetValue("/tmp/vault")
	cmd, _ = initDialog.Update(key("enter"))
	req := cmd().(tuiExecRequestMsg)
	if got := strings.Join(req.sub, " "); got != "init /tmp/vault --no-git" {
		t.Fatalf("init args = %q", got)
	}
	if req.stdin != "" {
		t.Fatalf("init feeds stdin %q; only the share password may", req.stdin)
	}
}

func TestTUISharePasswordPreservesWhitespaceAndResultPersists(t *testing.T) {
	app := &application{ctx: context.Background()}
	m := app.testModel(t)
	res := *m.selectedResource()
	opened := menuCommand(t, m.shareDialog(res).(*tuiMenu), "p")().(tuiOpenDialogMsg)
	secret := opened.dialog.(*tuiInput)
	if secret.trimSpace || secret.input.EchoMode != textinput.EchoPassword {
		t.Fatal("share password input is not exact masked input")
	}
	secret.input.SetValue("  exact password  ")
	cmd, done := secret.Update(key("enter"))
	if !done {
		t.Fatal("password dialog did not close")
	}
	req := cmd().(tuiExecRequestMsg)
	if req.stdin != "  exact password  \n" {
		t.Fatalf("password stdin = %q", req.stdin)
	}
	if got := strings.Join(req.sub, " "); got != "share r1 --password-stdin" {
		t.Fatalf("share args = %q", got)
	}

	retry := func() tea.Msg { return "retried" }
	dialog := &tuiResultDialog{title: "Clipboard unavailable", body: "https://example.test/x/id#key", retry: retry}
	if !strings.Contains(dialog.View(80), "https://example.test/x/id#key") {
		t.Fatal("exact link missing from persistent dialog")
	}
	got, closed := dialog.Update(key("r"))
	if closed || got == nil || got().(string) != "retried" {
		t.Fatal("retry did not keep result dialog open")
	}
}
