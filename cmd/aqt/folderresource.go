// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/client"
	"github.com/aquitano/aqt-sync/internal/crypto"
	"github.com/aquitano/aqt-sync/internal/packio"
	"github.com/aquitano/aqt-sync/internal/syncengine"
)

// uploadTreeObjects seals a folder's Merkle DAG, uploading the node objects the
// server lacks (via the same pack pipeline as file content), and returns the tree
// root plus the resource's full GC roots: every directory-node id unioned with every
// file-chunk id reachable from the root. The objects must be on the server before
// the resource PUT roots them, hence the flush.
func (app *application) uploadTreeObjects(cl *client.Client, conv crypto.ConvergenceKey, m syncengine.Manifest) (syncengine.TreeRoot, []string, error) {
	up := app.newUploader(cl, nil)
	defer func() { _ = up.Wait() }()
	root, refs, err := syncengine.SealTree(m, conv, up, openSealMemo())
	if err != nil {
		return syncengine.TreeRoot{}, nil, err
	}
	if err := up.Flush(); err != nil {
		return syncengine.TreeRoot{}, nil, err
	}
	return root, refs, nil
}

// openRemoteTree reconstructs a folder's manifest from its tree root: it decrypts
// the tiny root, then walks the DAG level by level, locating each level's directory
// nodes in one round-trip and range-fetching their packs grouped. The inverse of
// uploadTreeObjects.
func openRemoteTree(cl *client.Client, blob crypto.SealedBlob, ck crypto.ContentKey, resourceID string) (syncengine.Manifest, error) {
	return openRemoteTreeReusingBase(cl, blob, ck, resourceID, nil)
}

type baseTree struct {
	manifest syncengine.Manifest
	conv     *crypto.ConvergenceKey
	nodes    map[string][]byte
}

func sameChunk(a, b crypto.Chunk) bool {
	return a.ID == b.ID && a.Len == b.Len && a.Alg == b.Alg && bytes.Equal(a.Key, b.Key)
}

func sameTreeRoot(a, b *crypto.Chunk) bool {
	return a != nil && b != nil && sameChunk(*a, *b)
}

// The resource version can advance without integrating its tree, e.g. on a
// push-only sync. Authenticate the root on every attempt and match the whole
// descriptor, including the key and decoding parameters that OpenNode checks.
func openRemoteTreeReusingBase(cl *client.Client, blob crypto.SealedBlob, ck crypto.ContentKey, resourceID string, base *baseTree) (syncengine.Manifest, error) {
	root, err := syncengine.OpenTreeRoot(blob, ck, resourceID)
	if err != nil {
		return syncengine.Manifest{}, err
	}
	var nodes map[string][]byte
	if base != nil {
		m := base.manifest
		if sameTreeRoot(m.ReconciledRoot, &root.Root) {
			m.Version = root.Version
			return m, nil
		}
		// On a changed tree, seal once across retries to serve shared subtrees
		// locally. OpenTreeBatched verifies each node from either source.
		if base.nodes == nil {
			base.nodes, err = syncengine.SealTreeCiphertexts(m, *base.conv, openSealMemo())
			if err != nil {
				return syncengine.Manifest{}, err
			}
		}
		nodes = base.nodes
	}
	m, err := syncengine.OpenTreeBatched(root, newBatchNodeFetcher(cl, nodes))
	if err != nil {
		return syncengine.Manifest{}, err
	}
	m.ReconciledRoot = &root.Root
	return m, nil
}

// newBatchNodeFetcher returns a level-batch fetch for directory-node objects: it
// locates a whole level's ids in one call and range-fetches their packs grouped (via
// packio.Source), so a tree walk pays one locate per level instead of two round-trips per
// node. One packio.Source (and its LRU) is shared across every level of the walk, so a
// pack carrying nodes from several levels is fetched once, not once per level. seed
// carries node ciphertexts already in hand (the base tree in the reuse path), served
// from memory without a fetch; fetched nodes are cached across levels since the DAG
// may revisit a shared subtree id, and persist in the on-disk node cache, so a later
// command (find, diff, clone, a cold reconcile) re-fetches only nodes it has never
// seen — content addressing makes a disk hit exactly as trustworthy as a server fetch,
// since OpenNode verifies either against the id. A node the owner no longer stores —
// a concurrent sync superseded this version and GC reaped it — surfaces from
// packio.Source.Get as client.ErrNotFound so a manifest read can retry against the
// current version.
func newBatchNodeFetcher(cl *client.Client, seed map[string][]byte) func([]string) (map[string][]byte, error) {
	src := packio.NewEmptySource(cl)
	return cachedMetadataFetcher(seed, func(ids []string) (map[string][]byte, error) {
		if err := src.Locate(ids); err != nil {
			return nil, err
		}
		out := make(map[string][]byte, len(ids))
		for _, id := range ids {
			ct, err := src.Get(id)
			if err != nil {
				return nil, err
			}
			out[id] = ct
		}
		return out, nil
	})
}

type folderCommit struct {
	api.PutResourceResponse
	root syncengine.TreeRoot
}

// createFolder registers a new folder resource. The create seals unbound — the id
// does not exist yet — and bindCreated immediately re-seals root and metadata under
// the id the server assigned, which is the form every read expects.
func (app *application) createFolder(cl *client.Client, conv crypto.ConvergenceKey, m syncengine.Manifest, ck crypto.ContentKey, mk crypto.MasterKey, dir string) (folderCommit, error) {
	root, _, err := app.uploadTreeObjects(cl, conv, m)
	if err != nil {
		return folderCommit{}, err
	}
	root.Seq = 1
	blob, err := syncengine.SealTreeRoot(root, ck, "")
	if err != nil {
		return folderCommit{}, err
	}
	metaJSON, err := json.Marshal(api.Metadata{Name: filepath.Base(dir), Kind: api.KindFolder, Tree: true})
	if err != nil {
		return folderCommit{}, err
	}
	metaBlob, err := crypto.SealBound(metaJSON, ck, crypto.AADMeta, "")
	if err != nil {
		return folderCommit{}, err
	}
	wrapped, err := crypto.WrapKey(ck, [crypto.KeySize]byte(mk))
	if err != nil {
		return folderCommit{}, err
	}
	req := api.PutResourceRequest{
		Visibility: api.Private, Blob: blob, EncryptedMeta: metaBlob,
		WrappedKey:  &wrapped,
		IdentityKey: crypto.IdentityKey(mk),
		MinClient:   api.CapabilitySequencedRoots,
	}
	resp, err := cl.PutResource(req)
	if err != nil {
		return folderCommit{}, err
	}
	resp, err = bindCreated(cl, req, resp, ck, metaJSON, func(id string) (crypto.SealedBlob, error) {
		return syncengine.SealTreeRoot(root, ck, id)
	})
	return folderCommit{resp, root}, err
}

// gcRearmThreshold is how long a push may run before the pre-PUT chunk re-check
// fires. The server keeps an uploaded-but-unrooted pack alive for a fixed grace
// period (one hour); a push that has consumed a substantial fraction of it risks
// GC sweeping its earliest packs before the manifest PUT roots them.
const gcRearmThreshold = 15 * time.Minute

// rearmUploadedChunks re-checks a long push's chunk ids against the server just
// before the manifest PUT. The server-side check bumps the age guard of every pack
// still holding a present id, so packs uploaded early in a multi-hour push cannot
// be swept in the moments before the PUT roots them. Ids already swept mean GC won
// the race outright: fail with the recovery path (a re-run re-uploads exactly the
// missing chunks) instead of letting the PUT bounce off the server's foreign-key
// backstop. Short pushes — the overwhelmingly common case — skip the round trip.
func rearmUploadedChunks(check func([]string) ([]string, error), ids []string, started time.Time) error {
	if started.IsZero() || time.Since(started) < gcRearmThreshold {
		return nil
	}
	missing, err := check(ids)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("%d uploaded chunk(s) were garbage-collected before this push could commit; re-run `aqt sync` to re-upload them", len(missing))
	}
	return nil
}

// putFolderUpdate replaces an existing folder's manifest, conditional on the
// resource still being at expectedVersion (else the server returns a conflict).
// The encrypted metadata (the folder name sealed at init) is carried forward
// unchanged, so a sync never clobbers it; it is checked against the id first, since
// a write must not carry forward metadata this client cannot read.
//
// vis is the resource's current visibility, carried forward for the same reason: a
// sync pushes content, it does not re-share or un-share. Hardcoding private here made
// the first sync after `aqt share` silently kill the link (the server takes visibility
// from every PUT). The link's lifecycle policy is preserved server-side, since this
// request carries none.
// A private update omits ChunkRefs — reachability is the client's job, and the
// refs would otherwise cap folder size at the wire header. A public resource, and
// a private one carrying grants this device did not know about (the server
// refuses the refs-less write), send the full set as its readers' fetch scope.
//
// seq is the counter sealed into the new root: one more than the root this update
// replaces.
func (app *application) putFolderUpdate(cl *client.Client, conv crypto.ConvergenceKey, id string, vis api.Visibility, m syncengine.Manifest, meta crypto.SealedBlob, ck crypto.ContentKey, mk crypto.MasterKey, expectedVersion, seq int) (folderCommit, error) {
	root, refs, err := app.uploadTreeObjects(cl, conv, m)
	if err != nil {
		return folderCommit{}, err
	}
	root.Seq = seq
	blob, err := syncengine.SealTreeRoot(root, ck, id)
	if err != nil {
		return folderCommit{}, err
	}
	metaBlob, err := verifiedMetaBound(meta, ck, id)
	if err != nil {
		return folderCommit{}, err
	}
	wrapped, err := crypto.WrapKey(ck, [crypto.KeySize]byte(mk))
	if err != nil {
		return folderCommit{}, err
	}
	req := api.PutResourceRequest{
		ID: id, Visibility: vis, Blob: blob, EncryptedMeta: metaBlob,
		WrappedKey: &wrapped, ChunkRefs: refs, ExpectedVersion: expectedVersion,
		MinClient: api.CapabilitySequencedRoots,
	}
	if vis == api.Private {
		req.ChunkRefs = nil
	}
	resp, err := cl.PutResource(req)
	if vis == api.Private && errors.Is(err, client.ErrSharedNeedsRefs) {
		req.ChunkRefs = refs
		resp, err = cl.PutResource(req)
	}
	return folderCommit{resp, root}, err
}
