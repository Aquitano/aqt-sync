// SPDX-License-Identifier: AGPL-3.0-or-later

package syncengine

import (
	"slices"
	"testing"
)

func TestPullOnlyConflicts(t *testing.T) {
	root := t.TempDir()
	base := Manifest{
		Entries: []Entry{{Path: "file", Hash: "base"}},
		Dirs:    []DirEntry{{Path: "dir", Mode: 0o755}},
	}
	local := Manifest{Dirs: []DirEntry{{Path: "dir", Mode: 0o750}}}
	remote := Manifest{
		Entries: []Entry{{Path: "file", Hash: "edited"}, {Path: "new", Hash: "new"}},
		Dirs:    []DirEntry{{Path: "dir", Mode: 0o700}},
	}
	policy := SyncPolicy{Direction: PullOnly}
	plan, err := policy.Plan(root, local, &base, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Blocked() || !slices.Equal(plan.Conflicts, []string{"dir", "file"}) {
		t.Fatalf("blocking conflicts = %v", plan.Conflicts)
	}
	policy.Conflicts = PreserveRemote
	if _, err := policy.Plan(root, local, &base, remote); err == nil {
		t.Fatal("pull-only accepted a conflict policy that writes to the remote")
	}
	policy.Conflicts = ForceLocal
	plan, err = policy.Plan(root, local, &base, remote)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Blocked() || plan.Skipped != 2 || len(plan.Dirs) != 0 ||
		!slices.Equal(plan.Files, []Action{{Path: "new", Kind: Download}}) {
		t.Fatalf("forced pull = %+v", plan)
	}
	policy.Direction = PushOnly
	plan, err = policy.Plan(root, local, &base, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Files, []Action{{Path: "file", Kind: DeleteRemote}}) ||
		!slices.Equal(plan.Dirs, []Action{{Path: "dir", Kind: Upload}}) {
		t.Fatalf("forced push = %+v", plan)
	}
}

func TestPullOnlyKeepsSkippedModeChangePending(t *testing.T) {
	base := Manifest{Entries: []Entry{{Path: "file", Hash: "same", Mode: 0o644}}}
	local := Manifest{Entries: []Entry{{Path: "file", Hash: "same", Mode: 0o755}}}
	policy := SyncPolicy{Direction: PullOnly}
	plan, err := policy.Plan(t.TempDir(), local, &base, base)
	if err != nil {
		t.Fatal(err)
	}
	work := plan.FileWork(local.ByPath(), base.ByPath())
	if len(plan.Files) != 0 || work.RemoteChanged || work.NewBase["file"].Mode != 0o644 {
		t.Fatalf("pull consumed a local mode change: plan=%+v work=%+v", plan, work)
	}
}
