package owneroauth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/wevial/croton-mcp/bridge"
	bolt "go.etcd.io/bbolt"
)

var errUnknownClient = errors.New("unknown client ID")

type pairedClient struct {
	ID, Name string
}

func validClientID(id string) bool {
	if len(id) != 43 {
		return false
	}

	b, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(b) == 32
}

func listClients(db *bolt.DB, visit func(pairedClient) error) error {
	const pageSize = 64
	var start []byte
	page := make([]pairedClient, 0, pageSize)
	for {
		page = page[:0]
		var next []byte
		err := db.View(func(tx *bolt.Tx) error {
			clients := tx.Bucket([]byte("clients"))
			if clients == nil {
				return nil
			}

			cursor := clients.Cursor()
			id, name := cursor.Seek(start)
			for id != nil && len(page) < pageSize {
				if !validClientID(string(id)) || name == nil || len(name) > maxClientNameBytes {
					return errState
				}
				page = append(page, pairedClient{ID: string(id), Name: string(name)})
				id, name = cursor.Next()
			}
			next = bytes.Clone(id)
			return nil
		})
		if err != nil {
			return err
		}

		for _, client := range page {
			if err := visit(client); err != nil {
				return err
			}
		}
		if next == nil {
			return nil
		}
		start = next
	}
}

func unpair(db *bolt.DB, id string) error {
	return db.Update(func(tx *bolt.Tx) error {
		clients := tx.Bucket([]byte("clients"))
		found := clients != nil && clients.Get([]byte(id)) != nil
		if found {
			if err := clients.Delete([]byte(id)); err != nil {
				return err
			}
		}

		families := tx.Bucket([]byte("families"))
		if families != nil {
			key := digest(id)
			if family := families.Bucket(key); family != nil {
				// The family stores the current bearer's hash even for records without a Client field.
				var state refreshFamily
				access := tx.Bucket([]byte("access"))
				if access == nil || json.Unmarshal(family.Get([]byte("current")), &state) != nil {
					return errState
				}
				if err := access.Delete(state.Access); err != nil {
					return err
				}
				if err := families.DeleteBucket(key); err != nil {
					return err
				}
				found = true
			}
		}

		for _, name := range []string{"deliveries", "codes", "access"} {
			b := tx.Bucket([]byte(name))
			if b == nil {
				return errState
			}

			c := b.Cursor()
			for k, v := c.First(); k != nil; {
				var record struct{ Client string }
				if json.Unmarshal(v, &record) != nil {
					return errState
				}
				if record.Client != id {
					k, v = c.Next()
					continue
				}

				if err := c.Delete(); err != nil {
					return err
				}
				found = true
				k, v = c.Seek(k)
			}
		}

		if !found {
			return errUnknownClient
		}
		return nil
	})
}

// Admin sends a local owner command or takes the exclusive store lock when
// there is no listener. A connected peer's denial is always final.
func Admin(ctx context.Context, dir, command, id string, tty io.Writer) error {
	request := command
	switch {
	case command == "clients" && id == "":
	case command == "unpair" && validClientID(id):
		request += " " + id
	default:
		return errInvalid
	}

	display := func(client pairedClient) error {
		_, err := fmt.Fprintf(tty, "%s\t%+q\n", client.ID, client.Name)
		return err
	}

	conn, err := sendOwnerRequest(ctx, dir, request)
	if errors.Is(err, errOffline) {
		db, err := openStore(dir, false)
		if err != nil {
			return errState
		}
		defer db.Close()

		if command == "clients" {
			err = listClients(db, display)
		} else {
			err = unpair(db, id)
		}
		if err != nil && !errors.Is(err, errUnknownClient) {
			return errState
		}
		return err
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	// The owner revokes only after any write submission, which a Bridge command timeout bounds.
	if command == "unpair" && conn.SetDeadline(time.Now().Add(bridge.MaxOperationTimeout+2*time.Second)) != nil {
		return errState
	}

	// One bounded JSON line per client, followed by the final status.
	rows := bufio.NewScanner(conn)
	rows.Buffer(nil, maxOwnerReplyBytes)
	for rows.Scan() {
		var out reply
		if json.Unmarshal(rows.Bytes(), &out) != nil {
			return errState
		}
		if !out.OK {
			if out.UnknownClient {
				return errUnknownClient
			}
			return errState
		}
		if out.Client == nil {
			return nil
		}
		if command != "clients" || !validClientID(out.Client.ID) || len(out.Client.Name) > maxClientNameBytes {
			return errState
		}
		if err := display(*out.Client); err != nil {
			return err
		}
	}
	return errState
}
