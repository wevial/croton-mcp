//go:build linux || darwin

package owneroauth

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestListClientsReleasesTransactionBeforeOutput(t *testing.T) {
	a := openTest(t, privateDir(t), Defaults())
	var want []pairedClient
	err := a.db.Update(func(tx *bolt.Tx) error {
		clients, err := tx.CreateBucket([]byte("clients"))
		if err != nil {
			return err
		}

		for i := range 150 {
			client := pairedClient{ID: fmt.Sprintf("%042dA", i), Name: fmt.Sprintf("client-%d.test", i)}
			if err := clients.Put([]byte(client.ID), []byte(client.Name)); err != nil {
				return err
			}
			want = append(want, client)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var got []pairedClient
	err = listClients(a.db, func(client pairedClient) error {
		if a.db.Stats().OpenTxN != 0 {
			t.Fatal("listing held a read transaction during output")
		}
		got = append(got, client)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatal("paged listing did not return every client in order")
	}
}

func TestUnpairRevokesPendingRegistration(t *testing.T) {
	dir := privateDir(t)
	a := openTest(t, dir, Defaults())
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	a.start()
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	req, err := a.authorize(authorizationQuery(id, nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}

	if err := Admin(t.Context(), dir, "unpair", id, &bytes.Buffer{}); err != nil {
		t.Fatalf("unpairing a pending registration returned %v", err)
	}
	if a.approve(t.Context(), "", req.comparison, time.Time{}, false) == nil {
		t.Fatal("approved a request of an unpaired registration")
	}
	if _, err := a.authorize(authorizationQuery(id, nativeRedirect)); err == nil {
		t.Fatal("unpaired registration started authorization")
	}
	if err := Admin(t.Context(), dir, "unpair", id, &bytes.Buffer{}); !errors.Is(err, errUnknownClient) {
		t.Fatalf("unpairing a revoked registration again returned %v", err)
	}
}

func TestUnpairRevokesUnattendedRegistration(t *testing.T) {
	dir := privateDir(t)
	settings := Defaults()
	settings.Tailnet = Tailnet{Origin: "https://owner.tail.test"}
	a := openTest(t, dir, settings)
	stop, err := a.ListenOwner(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)

	// Registered without a window, approved from the tailnet, not yet collected.
	id := registerClient(t, a, registration{Redirects: []string{nativeRedirect}})
	req, err := a.authorize(authorizationQuery(id, nativeRedirect))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.approve(t.Context(), req.requestID, req.comparison, time.Time{}, true); err != nil {
		t.Fatal(err)
	}

	if err := Admin(t.Context(), dir, "unpair", id, &bytes.Buffer{}); err != nil {
		t.Fatalf("unpairing an unattended registration returned %v", err)
	}
	if _, err := a.finish(req.owner, req.browser); err == nil {
		t.Fatal("unpaired unattended registration collected its code")
	}
}
