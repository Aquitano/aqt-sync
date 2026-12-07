// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build windows

package server

import (
	"bytes"
	"io"
	"testing"

	"github.com/aquitano/aqt-sync/internal/api"
	"github.com/aquitano/aqt-sync/internal/crypto"
)

// A streamed download holds the blob open until it ends. Windows refuses to unlink a
// file while any open handle withholds delete sharing, so the update that supersedes
// the blob mid-download must still be able to remove it.
func TestBlobSupersededMidDownloadIsRemoved(t *testing.T) {
	t.Parallel()
	s := newStore(t)
	owner := s.mustAccount(t, "streaming@example.com")
	ck, _ := crypto.GenerateContentKey()
	put := func(id string, expected int, body string) (string, crypto.SealedBlob) {
		blob, _ := crypto.Seal([]byte(body), ck, crypto.AADBlob)
		meta, _ := crypto.Seal([]byte(`{"name":"f","size":0}`), ck, crypto.AADMeta)
		wrapped, _ := crypto.WrapKey(ck, [crypto.KeySize]byte{})
		rid, _, err := s.PutResource(owner, api.CapabilityIDBinding, api.PutResourceRequest{
			ID: id, Visibility: api.Private, Blob: blob, EncryptedMeta: meta,
			WrappedKey: &wrapped, ExpectedVersion: expected,
		})
		if err != nil {
			t.Fatalf("put %q: %v", body, err)
		}
		return rid, blob
	}
	id, old := put("", 0, "v1")
	_, download, _, err := s.OpenResourceUncounted(id, owner)
	if err != nil {
		t.Fatal(err)
	}
	put(id, 1, "v2")

	got, err := io.ReadAll(download)
	_ = download.Close()
	if err != nil || !bytes.Equal(got, old.Ciphertext) {
		t.Fatalf("download read %d bytes err=%v after the supersede, want the original %d", len(got), err, len(old.Ciphertext))
	}
	if n := countBlobs(t, s.blobsDir); n != 1 {
		t.Fatalf("blobsDir has %d blob files after the download closed, want 1 (superseded blob orphaned)", n)
	}
}
