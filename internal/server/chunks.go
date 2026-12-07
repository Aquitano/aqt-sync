// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/aquitano/aqt-sync/internal/api"
)

// maxPublicObjectIDs caps how many ids one request may carry across the object and
// chunk endpoints (public/grant object reads, chunks/check, chunks/locate). It
// mirrors the client-side batch caps (locateBatchSize/checkBatchSize), keeping a
// single response's pack-read set bounded no matter how the caller frames its batches.
const maxPublicObjectIDs = 10_000

// gcMinAge is the age guard for garbage collection: a pack younger than this is
// never swept, so an in-flight push's freshly uploaded packs survive until its
// manifest commits and roots their objects.
const gcMinAge = time.Hour

// exhaustedObjectGrace bounds how long a link's content objects stay fetchable after
// its last read permit is spent. The root read is the gate; this window only has to
// outlast the pull that read consented to, so a recipient cannot keep pulling (or
// forward the link and let someone else pull) until the GC sweep reclaims the row.
const exhaustedObjectGrace = 10 * time.Minute

func (s *Server) handleCheckChunks(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	var req api.ChunkCheckRequest
	if !bindJSON(c, &req) {
		return
	}
	if len(req.IDs) > maxPublicObjectIDs {
		abortCode(c, http.StatusBadRequest, "too many object ids in one request", api.ErrCodeTooManyIDs)
		return
	}
	missing, err := s.store.MissingChunks(owner, req.IDs)
	if err != nil {
		abort(c, http.StatusInternalServerError, "chunk check failed")
		return
	}
	c.JSON(http.StatusOK, api.ChunkCheckResponse{Missing: missing})
}

// handleListChunks pages the calling account's complete object inventory for a client
// prune.
func (s *Server) handleListChunks(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	ids, next, err := s.store.ListOwnerChunks(owner, c.Query("cursor"))
	if errors.Is(err, errBadCursor) {
		abortCode(c, http.StatusBadRequest, "invalid pagination cursor", api.ErrCodeInvalidCursor)
		return
	}
	if err != nil {
		abort(c, http.StatusInternalServerError, "chunk list failed")
		return
	}
	c.JSON(http.StatusOK, api.ChunkListResponse{IDs: ids, NextCursor: next})
}

// handleDeleteChunks drops objects a client prune found unreachable from every root it
// holds. The store enforces the pack age guard; ids it skips as too young are
// reported, not failed, so the pruner retries them later.
func (s *Server) handleDeleteChunks(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	var req api.ChunkDeleteRequest
	if !bindJSON(c, &req) {
		return
	}
	if len(req.IDs) > maxPublicObjectIDs {
		abortCode(c, http.StatusBadRequest, "too many object ids in one request", api.ErrCodeTooManyIDs)
		return
	}
	deleted, skipped, freed, err := s.store.DeleteOwnerChunks(owner, req.IDs, gcMinAge)
	if err != nil {
		abort(c, http.StatusInternalServerError, "chunk delete failed")
		return
	}
	c.JSON(http.StatusOK, api.ChunkDeleteResponse{Deleted: deleted, SkippedRecent: skipped, FreedBytes: freed})
}

// handlePutPack stores one raw pack (application/octet-stream). The id in the path is the
// pack's content address; the store verifies it and every object slice, so a
// corrupt or mislabeled pack is rejected wholesale.
func (s *Server) handlePutPack(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	packID := c.Param("id")
	data, err := io.ReadAll(c.Request.Body)
	if bodyTooLarge(err) {
		abort(c, http.StatusRequestEntityTooLarge, "pack exceeds the maximum pack size")
		return
	}
	if err != nil {
		abort(c, http.StatusBadRequest, "read pack body failed")
		return
	}
	pack, err := verifyPack(packID, data)
	if err != nil {
		abortCode(c, http.StatusBadRequest, "uploaded pack is malformed or fails verification", api.ErrCodeBadPack)
		return
	}
	quota, err := s.effectiveQuota(owner)
	if err != nil {
		abort(c, http.StatusInternalServerError, "usage lookup failed")
		return
	}
	packQuota := quota
	if quota > 0 {
		// The usage read and the write must not interleave with another
		// quota-checked write of this account. Without a byte quota there is
		// nothing to keep exact, and the object cap is checked inside the store's
		// transaction, so a sync's concurrent pack uploads are not serialized here.
		defer s.accountLimits.lock(owner)()
		u, usageErr := s.store.AccountUsage(owner)
		packBytes, packErr := s.store.OwnerPackBytes(owner)
		if usageErr != nil || packErr != nil {
			abort(c, http.StatusInternalServerError, "usage lookup failed")
			return
		}
		// A pack the owner already stores adds nothing (the store only re-arms it), so
		// a retried upload whose first response was lost is not refused here.
		if u.StorageBytes+int64(len(data)) > quota {
			stored, err := s.store.packExists(owner, packID)
			if err != nil {
				abort(c, http.StatusInternalServerError, "usage lookup failed")
				return
			}
			if !stored {
				abortLimit(c, &LimitExceededError{Kind: "storageBytes", Current: u.StorageBytes, Limit: quota})
				return
			}
		}
		// At least 1: the store reads a non-positive cap as no cap at all.
		packQuota = max(1, quota-(u.StorageBytes-packBytes))
	}
	stored, err := s.store.storeVerifiedPack(owner, pack, packQuota, s.cfg.MaxObjects)
	if errors.Is(err, ErrQuotaExceeded) {
		if !abortLimit(c, err) {
			u, _ := s.store.AccountUsage(owner)
			abortLimit(c, &LimitExceededError{Kind: "storageBytes", Current: u.StorageBytes, Limit: quota})
		}
		return
	}
	if errors.Is(err, ErrNotFound) {
		abortNotFound(c)
		return
	}
	if err != nil {
		abort(c, http.StatusInternalServerError, "store pack failed")
		return
	}
	s.metrics.packBytesIn.Add(float64(len(data)))
	c.JSON(http.StatusOK, api.PutPackResponse{StoredObjects: stored})
}

// handleGetPack serves a pack's raw bytes, honoring Range so a pull can fetch only the
// byte span covering the objects it needs. The pack is streamed straight from disk,
// never loaded whole into memory.
func (s *Server) handleGetPack(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	path, err := s.store.PackFileForOwner(owner, c.Param("id"))
	if errors.Is(err, ErrNotFound) {
		abortNotFound(c)
		return
	}
	if err != nil {
		abort(c, http.StatusInternalServerError, "locate pack failed")
		return
	}
	f, err := openShared(path)
	if err != nil {
		abort(c, http.StatusInternalServerError, "open pack failed")
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		abort(c, http.StatusInternalServerError, "stat pack failed")
		return
	}
	// The pack is opaque ciphertext; set the type so ServeContent does not sniff it.
	c.Header("Content-Type", "application/octet-stream")
	http.ServeContent(c.Writer, c.Request, c.Param("id"), info.ModTime(), f)
	addResponseBytes(s.metrics.packBytesOut, c.Writer.Size())
}

// handleLocateChunks resolves object ids to pack byte ranges for the pull path.
func (s *Server) handleLocateChunks(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	var req api.LocateRequest
	if !bindJSON(c, &req) {
		return
	}
	if len(req.IDs) > maxPublicObjectIDs {
		abortCode(c, http.StatusBadRequest, "too many object ids in one request", api.ErrCodeTooManyIDs)
		return
	}
	locations, err := s.store.LocateObjects(owner, req.IDs)
	if err != nil {
		abort(c, http.StatusInternalServerError, "locate failed")
		return
	}
	c.JSON(http.StatusOK, api.LocateResponse{Locations: locations})
}

// handlePublicObjects serves exact object slices for a public streamed resource without
// auth. A share-link holder already has the content key (URL fragment) but object
// fetch is otherwise owner-scoped, so this is the only unauthenticated path to the
// packed object bytes. It answers EXACT per-object slices, never a raw pack range: a
// pack interleaves many resources' objects, and the client's span coalescing on raw
// ranges would let a public reader pull gap bytes belonging to a private neighbor.
//
// The response is a positional binary framing — for each requested id, a 4-byte
// big-endian length followed by exactly that many bytes, in request order.
func (s *Server) handlePublicObjects(c *gin.Context) {
	var req api.PublicObjectsRequest
	if !bindJSON(c, &req) {
		return
	}
	if len(req.IDs) > maxPublicObjectIDs {
		abortCode(c, http.StatusBadRequest, "too many object ids in one request", api.ErrCodeTooManyIDs)
		return
	}
	owner, locs, err := s.store.PublicObjectSlices(c.Param("id"), req.IDs)
	if errors.Is(err, ErrNotFound) {
		abortNotFound(c)
		return
	}
	if errors.Is(err, ErrGone) {
		abortGone(c)
		return
	}
	if err != nil {
		abort(c, http.StatusInternalServerError, "locate failed")
		return
	}
	s.writeObjectFrames(c, owner, locs, s.metrics.publicObjectBytes)
}

// writeObjectFrames streams resolved object slices as the positional binary
// framing (4-byte big-endian length + bytes per id, in request order), shared by
// the public and grant object endpoints.
func (s *Server) writeObjectFrames(c *gin.Context, owner string, locs []api.ObjectLocation, counter prometheus.Counter) {
	if !acceptsObjectFrames(c.GetHeader("Accept")) {
		abort(c, http.StatusNotAcceptable, "no acceptable object-frame representation; request version=1 object frames")
		return
	}
	c.Header("Content-Type", api.ObjectFramesMediaType)
	c.Status(http.StatusOK)

	// Keep each pack open for the response's duration: a streamed file's objects
	// cluster into a handful of packs, so this bounds open fds without re-opening per
	// slice. Closed before returning.
	open := map[string]*os.File{}
	defer func() {
		for _, f := range open {
			_ = f.Close()
		}
	}()

	defer func() { addResponseBytes(counter, c.Writer.Size()) }()

	// Past the first byte the headers are committed, so a disk error can only
	// truncate the body; the client detects the short read off the length framing.
	var lenbuf [4]byte
	for _, loc := range locs {
		f, ok := open[loc.PackID]
		if !ok {
			var err error
			f, err = openShared(s.store.packPath(owner, loc.PackID))
			if err != nil {
				return
			}
			open[loc.PackID] = f
		}
		binary.BigEndian.PutUint32(lenbuf[:], uint32(loc.Len))
		if _, err := c.Writer.Write(lenbuf[:]); err != nil {
			return
		}
		if _, err := f.Seek(loc.Off, io.SeekStart); err != nil {
			return
		}
		if _, err := io.CopyN(c.Writer, f, loc.Len); err != nil {
			return
		}
	}
}

func acceptsObjectFrames(header string) bool {
	if header == "" {
		return true
	}
	for _, item := range strings.Split(header, ",") {
		mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(item))
		if err != nil {
			continue
		}
		if raw := params["q"]; raw != "" {
			q, err := strconv.ParseFloat(raw, 64)
			if err != nil || q <= 0 || q > 1 {
				continue
			}
		}
		switch mediaType {
		case "application/vnd.aqt.object-frames":
			if params["version"] == "1" {
				return true
			}
		case "application/octet-stream", "application/*", "*/*":
			return true
		}
	}
	return false
}

func (s *Server) handleRunGC(c *gin.Context) {
	owner := c.GetString(ownerContextKey)
	// GC sweeps fully-dead packs first, then compacts the dead objects trapped in
	// still-live ones; both honor the same age guard, and the whole sequence is
	// serialized per owner inside the store.
	res, err := s.store.GC(owner, gcMinAge)
	if err != nil {
		abort(c, http.StatusInternalServerError, "gc failed")
		return
	}
	s.metrics.observeGC("client", res)
	c.JSON(http.StatusOK, res)
}
