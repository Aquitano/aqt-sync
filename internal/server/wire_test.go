// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/crypto"
)

// TestRawResourceRoundTrip drives the octet-stream wire path end to end: the blob
// ciphertext travels verbatim (no base64), and both the bytes and the sealed
// metadata survive the round trip.
func TestRawResourceRoundTrip(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, mk := h.signup("raw@example.com", "correct horse battery staple")

	plaintext := []byte("DATABASE_URL=postgres://localhost/app\nAPI_KEY=sk-live-123\n")
	ck, _ := crypto.GenerateContentKey()
	blob, err := crypto.Seal(plaintext, ck, crypto.AADBlob)
	if err != nil {
		t.Fatal(err)
	}
	metaJSON, _ := json.Marshal(api.Metadata{Name: ".env", Size: int64(len(plaintext))})
	metaBlob, _ := crypto.Seal(metaJSON, ck, crypto.AADMeta)
	wrapped, _ := crypto.WrapKey(ck, [crypto.KeySize]byte(mk))

	body, err := api.EncodeResourceUpload(api.PutResourceRequest{
		Visibility:    api.Private,
		Blob:          blob,
		EncryptedMeta: metaBlob,
		WrappedKey:    &wrapped,
		MinClient:     api.CapabilityBaseline,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := h.raw(http.MethodPost, "/v1/resources", token,
		map[string]string{"Content-Type": api.ResourceEnvelopeMediaType}, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("raw put: %d (%s)", rec.Code, rec.Body.String())
	}
	var put api.PutResourceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &put); err != nil {
		t.Fatalf("decode put response: %v", err)
	}

	rec = h.raw(http.MethodGet, "/v1/resources/"+put.ID, token,
		map[string]string{"Accept": "application/octet-stream"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("raw get: %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != api.ResourceEnvelopeMediaType {
		t.Fatalf("raw get content-type = %q, want versioned resource envelope", ct)
	}
	got, err := api.DecodeResourceDownload(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode raw download: %v", err)
	}
	if !bytes.Equal(got.Blob.Ciphertext, blob.Ciphertext) || !bytes.Equal(got.Blob.Nonce, blob.Nonce) {
		t.Fatal("blob ciphertext did not round-trip byte-identical")
	}
	if got.WrappedKey == nil {
		t.Fatal("expected wrapped key on a private resource")
	}
	unwrapped, err := crypto.UnwrapKey(*got.WrappedKey, [crypto.KeySize]byte(mk))
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	decrypted, err := crypto.Open(got.Blob, unwrapped, crypto.AADBlob)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("plaintext mismatch: %q", decrypted)
	}
	openedMeta, err := crypto.Open(got.EncryptedMeta, unwrapped, crypto.AADMeta)
	if err != nil {
		t.Fatalf("open meta: %v", err)
	}
	if !bytes.Equal(openedMeta, metaJSON) {
		t.Fatal("metadata did not round-trip")
	}
}

// TestResourceReadsBackInEitherRepresentation covers the one half of the old
// interop that survives: uploads are envelope-only, but a stored resource still
// reads back either as the envelope or as JSON, which is what the browser share
// page fetches.
func TestResourceReadsBackInEitherRepresentation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("interop@example.com", "another passphrase here now")

	ck, _ := crypto.GenerateContentKey()
	blob, _ := crypto.Seal([]byte("public snippet"), ck, crypto.AADBlob)
	metaBlob, _ := crypto.Seal([]byte(`{"name":"n.txt","size":14}`), ck, crypto.AADMeta)

	body, _ := api.EncodeResourceUpload(api.PutResourceRequest{
		Visibility: api.Public, Blob: blob, EncryptedMeta: metaBlob, MinClient: api.CapabilityBaseline,
	})
	rec := h.raw(http.MethodPost, "/v1/resources", token,
		map[string]string{"Content-Type": api.ResourceEnvelopeMediaType}, body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("raw put: %d (%s)", rec.Code, rec.Body.String())
	}
	var put api.PutResourceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &put); err != nil {
		t.Fatalf("decode raw put response: %v", err)
	}

	var jsonGot api.GetResourceResponse
	if code := h.do(http.MethodGet, "/v1/resources/"+put.ID, token, nil, &jsonGot); code != http.StatusOK {
		t.Fatalf("json get: %d", code)
	}
	if !bytes.Equal(jsonGot.Blob.Ciphertext, blob.Ciphertext) {
		t.Fatal("JSON read of an envelope upload lost the blob")
	}

	rec = h.raw(http.MethodGet, "/v1/resources/"+put.ID, token,
		map[string]string{"Accept": api.ResourceEnvelopeMediaType}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("raw get: %d", rec.Code)
	}
	rawGot, err := api.DecodeResourceDownload(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("decode raw download: %v", err)
	}
	if !bytes.Equal(rawGot.Blob.Ciphertext, blob.Ciphertext) {
		t.Fatal("envelope read lost the blob")
	}
}

// TestRawResourceBodyCapEnforced confirms the upload path honors maxResourceBody:
// an over-cap body is refused before it is buffered, not read whole into memory.
func TestRawResourceBodyCapEnforced(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("cap@example.com", "passphrase for the cap test")

	header := []byte(`{"visibility":"public","blobNonce":null}`)
	over := make([]byte, 4+len(header)+maxResourceBody+1)
	binary.BigEndian.PutUint32(over, uint32(len(header)))
	copy(over[4:], header)

	rec := h.raw(http.MethodPost, "/v1/resources", token,
		map[string]string{"Content-Type": api.ResourceEnvelopeMediaType}, over)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-cap raw put: got %d, want 413", rec.Code)
	}
}

// TestOverCapBodiesAnswer413 pins the contract the resource route already keeps for
// the JSON and pack routes: a body past its route's cap is payload_too_large, which
// tells the caller to send less, not invalid_request.
func TestOverCapBodiesAnswer413(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("cap413@example.com", "passphrase for the 413 test")

	for _, tc := range []struct {
		method, path string
		body         []byte
	}{
		{http.MethodPost, "/v1/snapshots", append([]byte(`{"resourceId":"`), bytes.Repeat([]byte("a"), maxControlBody)...)},
		{http.MethodPut, "/v1/packs/" + strings.Repeat("0", 64), make([]byte, maxPackBody+1)},
	} {
		rec := h.raw(tc.method, tc.path, token, map[string]string{"Content-Type": "application/json"}, tc.body)
		var e api.ErrorResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != http.StatusRequestEntityTooLarge || e.Code != api.ErrCodePayloadTooLarge {
			t.Errorf("%s %s over cap: got %d %q, want 413 %q", tc.method, tc.path, rec.Code, e.Code, api.ErrCodePayloadTooLarge)
		}
	}
}

// The blob nonce names the blob file, so a write whose nonce cannot name one is a
// client error: an empty nonce left the blob behind on delete, and a null or
// overlong one failed the write with a 500.
func TestPutResourceRejectsUnusableBlobNonce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("nonce@example.com", "passphrase for the nonce test")
	for _, nonce := range [][]byte{nil, {}, bytes.Repeat([]byte("n"), 200)} {
		var e api.ErrorResponse
		code := h.do(http.MethodPost, "/v1/resources", token, api.PutResourceRequest{
			Visibility: api.Public, Blob: crypto.SealedBlob{Nonce: nonce, Ciphertext: []byte("ciphertext")},
			EncryptedMeta: crypto.SealedBlob{Nonce: make([]byte, 24), Ciphertext: []byte("meta")},
		}, &e)
		if code != http.StatusBadRequest || e.Code != api.ErrCodeInvalidRequest {
			t.Errorf("%d-byte nonce: got %d %q, want 400 %q", len(nonce), code, e.Code, api.ErrCodeInvalidRequest)
		}
	}
}

// TestGzipNegotiatesJSON checks that a compressible JSON reply is gzip-encoded only
// when the client offers it, and decodes cleanly either way.
func TestGzipNegotiatesJSON(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("gz@example.com", "passphrase for gzip negotiation")

	// A check of many unknown ids echoes them all back — kilobytes of hex JSON,
	// well over the compression threshold.
	ids := make([]string, 400)
	for i := range ids {
		ids[i] = fmt.Sprintf("%064x", i)
	}
	reqBody, _ := json.Marshal(api.ChunkCheckRequest{IDs: ids})

	gzRec := h.raw(http.MethodPost, "/v1/chunks/check", token, map[string]string{
		"Content-Type":    "application/json",
		"Accept-Encoding": "gzip",
	}, reqBody)
	if gzRec.Code != http.StatusOK {
		t.Fatalf("gzip check: %d", gzRec.Code)
	}
	if enc := gzRec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", enc)
	}
	if gzRec.Body.Len() >= len(reqBody) {
		t.Fatalf("gzip body (%d) not smaller than the id list (%d)", gzRec.Body.Len(), len(reqBody))
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzRec.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	var decoded api.ChunkCheckResponse
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("decode gunzipped body: %v", err)
	}
	if len(decoded.Missing) != len(ids) {
		t.Fatalf("missing = %d, want %d", len(decoded.Missing), len(ids))
	}

	// No Accept-Encoding: identity, decodes directly.
	idRec := h.raw(http.MethodPost, "/v1/chunks/check", token,
		map[string]string{"Content-Type": "application/json"}, reqBody)
	if enc := idRec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("identity request got Content-Encoding %q", enc)
	}
	var identity api.ChunkCheckResponse
	if err := json.Unmarshal(idRec.Body.Bytes(), &identity); err != nil {
		t.Fatalf("decode identity body: %v", err)
	}
	if len(identity.Missing) != len(ids) {
		t.Fatalf("identity missing = %d, want %d", len(identity.Missing), len(ids))
	}
}

// TestGzipSkipsOctetStream confirms the middleware never compresses an
// already-encrypted pack body, even when the client offers gzip.
func TestGzipSkipsOctetStream(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("gzpack@example.com", "passphrase for the pack gzip test")
	packID, pack, _ := packOf("hello pack world for gzip", "second object here padded out")

	if rec := h.raw(http.MethodPut, "/v1/packs/"+packID, token,
		map[string]string{"Content-Type": "application/octet-stream"}, pack); rec.Code != http.StatusOK {
		t.Fatalf("put pack: %d (%s)", rec.Code, rec.Body.String())
	}

	rec := h.raw(http.MethodGet, "/v1/packs/"+packID, token,
		map[string]string{"Accept-Encoding": "gzip"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get pack: %d", rec.Code)
	}
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("pack body was compressed (Content-Encoding %q); ciphertext must ship raw", enc)
	}
	if !bytes.Equal(rec.Body.Bytes(), pack) {
		t.Fatal("pack GET under Accept-Encoding: gzip did not round-trip the bytes")
	}
}

func TestVersionedMediaNegotiationConformance(t *testing.T) {
	t.Parallel()
	if got, ok := negotiateResourceResponse("application/vnd.aqt.resource+json; version=1; q=0.2, application/vnd.aqt.resource+octet-stream; version=1; q=0.9"); !ok || got != resourceEnvelope {
		t.Fatalf("quality negotiation = %v/%v", got, ok)
	}
	if _, ok := negotiateResourceResponse("application/vnd.aqt.resource+json; version=2"); ok {
		t.Fatal("unsupported response version was accepted")
	}
	if acceptsObjectFrames("application/vnd.aqt.object-frames; version=1; q=0") {
		t.Fatal("q=0 object frames were accepted")
	}

	h := newHarness(t)
	token, _ := h.signup("media.com", "passphrase for media tests")
	// Uploads take the versioned envelope and nothing else: no sniffing an unlabelled
	// body as JSON, no unversioned octet-stream alias, no JSON request body at all.
	for _, contentType := range []string{
		"text/plain",
		"",
		"application/json",
		"application/octet-stream",
		"application/vnd.aqt.resource+json; version=1",
		"application/vnd.aqt.resource+octet-stream; version=2",
	} {
		rec := h.raw(http.MethodPost, "/v1/resources", token, map[string]string{"Content-Type": contentType}, []byte("nope"))
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Type %q on an upload = %d, want 415", contentType, rec.Code)
		}
	}
	ck, _ := crypto.GenerateContentKey()
	blob, _ := crypto.Seal([]byte("body"), ck, crypto.AADBlob)
	meta, _ := crypto.Seal([]byte(`{"name":"f","size":4}`), ck, crypto.AADMeta)
	var put api.PutResourceResponse
	if code := h.do(http.MethodPost, "/v1/resources", token, api.PutResourceRequest{Visibility: api.Public, Blob: blob, EncryptedMeta: meta}, &put); code != http.StatusCreated {
		t.Fatalf("create = %d", code)
	}
	rec := h.raw(http.MethodGet, "/v1/resources/"+put.ID, token, map[string]string{"Accept": "image/png"}, nil)
	if rec.Code != http.StatusNotAcceptable {
		t.Fatalf("unacceptable response = %d", rec.Code)
	}
}

// TestResourceWriteRefusals pins the two write-shape rules the client already
// obeys, in place of the leniency they replaced: a create is a POST (a PUT names
// the resource it replaces), and a declared min_client below the baseline is a
// client bug rather than something the server floors.
func TestResourceWriteRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, _ := h.signup("strict@example.com", "passphrase for the write refusals")
	envelope := map[string]string{"Content-Type": api.ResourceEnvelopeMediaType}

	ck, _ := crypto.GenerateContentKey()
	meta, _ := crypto.Seal([]byte(`{"name":"f","size":4}`), ck, crypto.AADMeta)
	upload := func(minClient int) []byte {
		blob, _ := crypto.Seal([]byte("body"), ck, crypto.AADBlob)
		body, err := api.EncodeResourceUpload(api.PutResourceRequest{
			Visibility: api.Public, Blob: blob, EncryptedMeta: meta, MinClient: minClient,
		})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}

	if rec := h.raw(http.MethodPut, "/v1/resources", token, envelope, upload(api.CapabilityBaseline)); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT without an id = %d, want 400", rec.Code)
	}
	if rec := h.raw(http.MethodPost, "/v1/resources", token, envelope, upload(api.CapabilityBaseline)); rec.Code != http.StatusCreated {
		t.Fatalf("POST create = %d, want 201", rec.Code)
	}
	if rec := h.raw(http.MethodPost, "/v1/resources", token, envelope, upload(0)); rec.Code != http.StatusBadRequest {
		t.Fatalf("undeclared min_client = %d, want 400", rec.Code)
	}
}

// The envelope download streams the blob from disk; its bytes must match the
// buffered encoding exactly, and it advertises the full length up front.
func TestStreamedResourceDownloadMatchesBufferedEncoding(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, mk := h.signup("streamed-download@example.com", "passphrase for streaming")
	put, code := h.putSized(token, mk, "", 1<<20)
	if code != http.StatusCreated {
		t.Fatalf("put = %d, want 201", code)
	}
	owner, err := h.store.OwnerByToken(token)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.store.GetResource(put.ID, owner)
	if err != nil {
		t.Fatal(err)
	}
	want, err := api.EncodeResourceDownload(res)
	if err != nil {
		t.Fatal(err)
	}

	rec := h.raw(http.MethodGet, "/v1/resources/"+put.ID, token,
		map[string]string{"Accept": api.ResourceEnvelopeMediaType}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d, want 200", rec.Code)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatalf("streamed body (%d bytes) differs from buffered encoding (%d bytes)", rec.Body.Len(), len(want))
	}
	if got := rec.Header().Get("Content-Length"); got != fmt.Sprint(len(want)) {
		t.Fatalf("Content-Length = %q, want %d", got, len(want))
	}
}

// The JSON download streams the blob from disk too; it must parse to the same object
// the buffered json.Marshal did, and advertise its full length up front.
func TestStreamedResourceJSONMatchesBufferedEncoding(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	token, mk := h.signup("streamed-json@example.com", "passphrase for streaming json")
	put, code := h.putSized(token, mk, "", 1<<20)
	if code != http.StatusCreated {
		t.Fatalf("put = %d, want 201", code)
	}
	owner, err := h.store.OwnerByToken(token)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.store.GetResource(put.ID, owner)
	if err != nil {
		t.Fatal(err)
	}
	buffered, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}

	rec := h.raw(http.MethodGet, "/v1/resources/"+put.ID, token, map[string]string{"Accept": "application/json"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get = %d, want 200", rec.Code)
	}
	var got, want any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("streamed body does not parse: %v", err)
	}
	if err := json.Unmarshal(buffered, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("streamed JSON parses to a different object than the buffered encoding")
	}
	if length := rec.Header().Get("Content-Length"); length != fmt.Sprint(rec.Body.Len()) {
		t.Fatalf("Content-Length = %q, want %d", length, rec.Body.Len())
	}
}

// stallingClient is a client that stops reading after a socket buffer's worth of the
// response. The server's Write that crosses that point blocks until release.
type stallingClient struct {
	header  http.Header
	taken   int
	stalled chan struct{}
	once    sync.Once
	release <-chan struct{}
}

func (c *stallingClient) Header() http.Header { return c.header }
func (c *stallingClient) WriteHeader(int)     {}
func (c *stallingClient) Write(p []byte) (int, error) {
	c.taken += len(p)
	if c.taken > 64<<10 {
		c.once.Do(func() { close(c.stalled) })
		<-c.release
	}
	return len(p), nil
}

// A public read needs no token, so a JSON read whose client stops reading must not
// hold memory in proportion to the blob; otherwise a few such requests from one
// address run the server out of memory.
func TestStalledJSONReadDoesNotHoldTheBlob(t *testing.T) {
	// Not parallel, because it measures the live heap and a concurrent test would move it.
	h := newHarness(t)
	token, _ := h.signup("stalled-json@example.com", "passphrase for stalled reads")
	const blobSize = 8 << 20
	ck, _ := crypto.GenerateContentKey()
	blob, _ := crypto.Seal(make([]byte, blobSize), ck, crypto.AADBlob)
	meta, _ := crypto.Seal([]byte(`{"name":"f","size":0}`), ck, crypto.AADMeta)
	var put api.PutResourceResponse
	if code := h.do(http.MethodPost, "/v1/resources", token, api.PutResourceRequest{
		Visibility: api.Public, Blob: blob, EncryptedMeta: meta,
	}, &put); code != http.StatusCreated {
		t.Fatalf("put = %d, want 201", code)
	}

	release := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() { close(release); wg.Wait() })
	const stalled = 4
	before := liveHeap()
	for range stalled {
		client := &stallingClient{header: http.Header{}, stalled: make(chan struct{}), release: release}
		req := httptest.NewRequest(http.MethodGet, "/v1/resources/"+put.ID, nil)
		req.Header.Set("Accept", "application/json")
		req.Header.Set(api.CapabilityHeader, strconv.Itoa(api.ClientCapability))
		wg.Go(func() { h.router.ServeHTTP(client, req) })
		select {
		case <-client.stalled:
		case <-time.After(10 * time.Second):
			t.Fatal("the read never filled a socket buffer")
		}
	}
	if grew := liveHeap() - before; grew > blobSize {
		t.Fatalf("%d stalled JSON reads of a %d MiB blob hold %d MiB; want under one blob in all",
			stalled, blobSize>>20, grew>>20)
	}
}

func liveHeap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}
