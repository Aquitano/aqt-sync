// SPDX-License-Identifier: AGPL-3.0-or-later

package syncengine

import (
	"errors"
	"maps"
	"slices"
)

// Direction selects which side of a reconciliation can receive changes.
type Direction uint8

// TwoWay is the default when neither one-way flag was set.
const (
	TwoWay Direction = iota
	PushOnly
	PullOnly
)

// ConflictPolicy determines whether the executor needs the remote side of a conflict.
type ConflictPolicy uint8

const (
	BlockConflicts ConflictPolicy = iota
	ForceLocal
	PreserveRemote
)

// SyncPolicy selects the actions to apply and which conflicts block the sync.
type SyncPolicy struct {
	Direction Direction
	Conflicts ConflictPolicy
}

// SyncPlan contains the actions for one attempt and the base they reconcile against.
// An untrusted base must also be discarded when recording the result.
type SyncPlan struct {
	Policy      SyncPolicy
	Base        Manifest
	Files, Dirs []Action
	Conflicts   []string // sorted, including paths resolved by policy
	Skipped     int
}

// Blocked reports whether the plan must stop before applying any changes.
func (p SyncPlan) Blocked() bool {
	return p.Policy.Conflicts == BlockConflicts && len(p.Conflicts) != 0
}

// Plan treats every difference as a conflict when there is no trusted base.
func (policy SyncPolicy) Plan(root string, local Manifest, base *Manifest, remote Manifest) (SyncPlan, error) {
	if policy.Conflicts == PreserveRemote && (policy.Direction != TwoWay || base == nil) {
		return SyncPlan{}, errors.New("preserving remote conflicts requires a two-way sync with a trusted base")
	}
	p := SyncPlan{Policy: policy}
	if base == nil {
		p.Files = PlanReconcile(local, remote)
		p.Dirs = PlanDirsReconcile(local, remote)
	} else {
		p.Base = *base
		p.Files = Plan(local, *base, remote)
		p.Dirs = PlanDirs(local, *base, remote)
		MarkTypeClashes(p.Files, p.Dirs, local)
		if err := MarkUntrackedDirClashes(root, p.Files, p.Dirs, local); err != nil {
			return SyncPlan{}, err
		}
		KeepParents(p.Files, p.Dirs, local)
	}

	// Even changes excluded by the direction can block a replacement or keep a
	// parent directory alive. Filter only after both streams have been reconciled.
	p.Files = selectActions(&p, p.Files, local.ByPath)
	p.Dirs = selectActions(&p, p.Dirs, local.DirsByPath)
	slices.Sort(p.Conflicts)
	p.Conflicts = slices.Compact(p.Conflicts)
	return p, nil
}

func selectActions[T any](p *SyncPlan, actions []Action, indexLocal func() map[string]T) []Action {
	kept := actions[:0]
	var local map[string]T
	for _, a := range actions {
		if a.Kind == Conflict {
			p.Conflicts = append(p.Conflicts, a.Path)
			if p.Policy.Conflicts == ForceLocal {
				if local == nil {
					local = indexLocal()
				}
				a.Kind = DeleteRemote
				if _, ok := local[a.Path]; ok {
					a.Kind = Upload
				}
			}
		}
		switch a.Kind {
		case Upload, DeleteRemote:
			if p.Policy.Direction == PullOnly {
				continue
			}
		case Download, DeleteLocal:
			if p.Policy.Direction == PushOnly {
				continue
			}
		}
		kept = append(kept, a)
	}
	p.Skipped += len(actions) - len(kept)
	return kept
}

// SyncWork holds the transfers and the two manifests they establish. The caller
// can still adjust NewBase for on-disk changes detected during execution.
type SyncWork[T any] struct {
	Merged, NewBase    map[string]T
	Uploads, Downloads []T
	LocalDeletes       []string
	RemoteChanged      bool
}

// FileWork uses the local entries after any clean text merges.
func (p SyncPlan) FileWork(local, remote map[string]Entry) SyncWork[Entry] {
	return syncWork(p.Files, local, p.Base.ByPath(), remote, func(l, r Entry) (Entry, bool) {
		// A pull-only scan hashes a file without keeping its content, and a base entry
		// without content is pushed as an empty file by the next mode change.
		r.MTime = l.MTime // this device's, for the next scan
		return r, !entryDiffers(l, r)
	})
}

// DirWork reconciles directory existence and modes alongside the file transfers.
func (p SyncPlan) DirWork(local, remote map[string]DirEntry) SyncWork[DirEntry] {
	return syncWork(p.Dirs, local, p.Base.DirsByPath(), remote, func(l, r DirEntry) (DirEntry, bool) {
		return l, !dirDiffers(l, r)
	})
}

// agree reports whether two sides hold the same thing, and the base entry for it.
func syncWork[T any](actions []Action, local, base, remote map[string]T, agree func(local, remote T) (T, bool)) SyncWork[T] {
	w := SyncWork[T]{Merged: make(map[string]T, len(remote)), NewBase: base}
	maps.Copy(w.Merged, remote)
	for _, a := range actions {
		switch a.Kind {
		case Upload, Conflict:
			if e, ok := local[a.Path]; ok {
				w.Merged[a.Path] = e
				w.NewBase[a.Path] = e
				w.Uploads = append(w.Uploads, e)
				w.RemoteChanged = true
				continue
			}
			// A local deletion winning over a remote edit must remove the entry.
			fallthrough
		case DeleteRemote:
			delete(w.Merged, a.Path)
			delete(w.NewBase, a.Path)
			w.RemoteChanged = true
		case Download:
			e := remote[a.Path]
			w.Downloads = append(w.Downloads, e)
			w.NewBase[a.Path] = e
		case DeleteLocal:
			w.LocalDeletes = append(w.LocalDeletes, a.Path)
			delete(w.NewBase, a.Path)
		}
	}

	// Agreement produces no action. Use the planner's equality rule here too,
	// or a skipped mode change with identical bytes would be recorded as synced.
	for path, l := range local {
		if r, ok := remote[path]; ok {
			if e, same := agree(l, r); same {
				w.NewBase[path] = e
			}
		}
	}
	for path := range w.NewBase {
		_, l := local[path]
		_, r := remote[path]
		if !l && !r {
			delete(w.NewBase, path)
		}
	}
	return w
}
