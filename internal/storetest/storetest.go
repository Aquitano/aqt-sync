// SPDX-License-Identifier: AGPL-3.0-or-later

// Package storetest gives tests a server data directory that is already migrated.
//
// Every migration is its own transaction, and so its own disk flush. Repeating
// all of them for each test cost more than the tests themselves.
package storetest

import (
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var template struct {
	once sync.Once
	db   []byte
	err  error
}

// Dir returns a fresh data directory holding the empty database that open
// creates. It takes server.OpenStore as an argument because the server package's
// own tests use it and could not import a helper that imports the server.
func Dir[S io.Closer](tb testing.TB, open func(dataDir string) (S, error)) string {
	tb.Helper()
	template.once.Do(func() { template.db, template.err = migratedDB(open) })
	if template.err != nil {
		tb.Fatalf("storetest: build the template database: %v", template.err)
	}
	dir := tb.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "aqt.db"), template.db, 0o600); err != nil {
		tb.Fatalf("storetest: %v", err)
	}
	return dir
}

func migratedDB[S io.Closer](open func(dataDir string) (S, error)) ([]byte, error) {
	dir, err := os.MkdirTemp("", "aqt-storetest-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	store, err := open(dir)
	if err != nil {
		return nil, err
	}
	// Closing the last connection folds the write-ahead log into aqt.db.
	if err := store.Close(); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, "aqt.db"))
}
