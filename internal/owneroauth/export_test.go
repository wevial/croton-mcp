package owneroauth

import (
	"bytes"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// HoldAuthority takes the authority lock, as a mail write in flight does,
// and the lane lock, as an unattended finish does, until release.
func HoldAuthority(a *Authority) (release func()) {
	a.mu.Lock()
	a.lane.Lock()
	return func() {
		a.lane.Unlock()
		a.mu.Unlock()
	}
}

// WithoutClientName runs f while id has no name record, as for a client
// paired before client listing.
func WithoutClientName(t testing.TB, a *Authority, id string, f func()) {
	t.Helper()
	var name []byte
	if err := a.db.Update(func(tx *bolt.Tx) error {
		clients := tx.Bucket([]byte("clients"))
		name = bytes.Clone(clients.Get([]byte(id)))
		return clients.Delete([]byte(id))
	}); err != nil || name == nil {
		t.Fatal("missing client name record")
	}
	f()
	if err := a.db.Update(func(tx *bolt.Tx) error { return recordClient(tx, id, string(name)) }); err != nil {
		t.Fatal(err)
	}
}
