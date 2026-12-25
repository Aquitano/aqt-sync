// SPDX-License-Identifier: AGPL-3.0-or-later

package syncengine

import (
	"sort"

	"github.com/aquitano/aqt-sync/internal/crypto"
)

const (
	ignoreFile = ".aqtignore"
	configFile = ".aqtconfig"
	// ControlDir is the per-folder state directory (last-synced manifest, etc.).
	ControlDir = ".aqt"
)

// Entry describes one entry in a tracked folder. A symlink stores its target in
// Link (it is never followed). A small regular file carries its bytes inline
// (the manifest is sealed, so this stays confidential); a larger one references
// content-addressed chunks. Hash is over the plaintext (or the link target) and
// drives change detection.
type Entry struct {
	Path      string         `json:"path"` // POSIX, relative to the tracked root
	Mode      uint32         `json:"mode"`
	Size      int64          `json:"size"`
	MTime     int64          `json:"mtime,omitempty"` // mod time (UnixNano); drives the stat fast-path, never change detection
	Hash      string         `json:"hash"`
	Link      string         `json:"link,omitempty"` // symlink target; set => this entry is a symlink
	Inline    []byte         `json:"inline,omitempty"`
	InlineAlg string         `json:"inlineAlg,omitempty"` // compression of Inline; empty = raw
	Chunks    []crypto.Chunk `json:"chunks,omitempty"`
}

// IsSymlink reports whether the entry describes a symbolic link.
func (e Entry) IsSymlink() bool { return e.Link != "" }

// DirEntry is a tracked directory: its POSIX path and mode. The flat manifest
// records directories so empty ones round-trip and directory permission changes
// propagate — neither of which a files-only manifest can express. A directory that
// merely contains files needs no DirEntry to exist (it is implied by its children's
// paths); a DirEntry pins its mode and keeps an empty directory alive.
type DirEntry struct {
	Path string `json:"path"` // POSIX, relative to the tracked root
	Mode uint32 `json:"mode"`
}

// Manifest is the flat description of a tracked folder. The server stores its
// encrypted directory nodes. The local base also records this device's mtimes.
type Manifest struct {
	Version int        `json:"version"`
	Entries []Entry    `json:"entries"`
	Dirs    []DirEntry `json:"dirs,omitempty"`
	// ReconciledRoot lives inside the sealed local base only when the entries
	// describe this entire remote tree, apart from this device's mtimes.
	ReconciledRoot *crypto.Chunk `json:"reconciledRoot,omitempty"`
	// LegacyBase requests an upgrade of the sealed JSON envelope on the next sync.
	LegacyBase bool `json:"-"`
	// Skipped names the tracked paths a scan could not read. It is diagnostics for
	// the caller to report, not part of the folder's description, so it never rides
	// in the sealed blob or the on-disk base — the entries of an unreadable path are
	// carried over from the base instead (see keepUnreadable).
	Skipped []SkippedPath `json:"-"`
	// Ignored holds the base paths, files and directories, that a scan carried over
	// because .aqtignore now excludes them (see keepIgnored). Plan acts on none of
	// them, in either direction. Like Skipped, it never leaves this process.
	Ignored map[string]bool `json:"-"`
}

// DirsByPath indexes the tracked directories by path.
func (m *Manifest) DirsByPath() map[string]DirEntry {
	out := make(map[string]DirEntry, len(m.Dirs))
	for _, d := range m.Dirs {
		out[d.Path] = d
	}
	return out
}

func sortDirs(ds []DirEntry) {
	sort.Slice(ds, func(i, j int) bool { return ds[i].Path < ds[j].Path })
}

// ByPath indexes entries by path.
func (m *Manifest) ByPath() map[string]Entry {
	out := make(map[string]Entry, len(m.Entries))
	for _, e := range m.Entries {
		out[e.Path] = e
	}
	return out
}

// Lookup returns the entry for a path, if present.
func (m *Manifest) Lookup(path string) (Entry, bool) {
	for _, e := range m.Entries {
		if e.Path == path {
			return e, true
		}
	}
	return Entry{}, false
}

func sortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool { return es[i].Path < es[j].Path })
}
