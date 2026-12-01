package forwardpolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"

	"github.com/wevial/croton-mcp/bridge"
	bolt "go.etcd.io/bbolt"
)

// Policy is the account's effective local forward policy.
type Policy struct {
	DailyLimit           int
	RememberedRecipients []string
	Version              uint64 `json:"-"` // Transaction that observed this policy.
}

func (p Policy) Remembers(recipient string) bool {
	address, ok := bridge.CanonicalForwardMailbox(recipient)
	return ok && slices.Contains(p.RememberedRecipients, address)
}

func (p *Policy) allow(address string) error {
	if slices.Contains(p.RememberedRecipients, address) {
		return nil
	}
	if len(p.RememberedRecipients) >= bridge.MaxRememberedRecipients {
		return ErrRecipientsFull
	}

	p.RememberedRecipients = append(p.RememberedRecipients, address)
	return nil
}

// The quota and policy share one checksum, transaction and interprocess lock.
// The first policy operation on a login seeds only its owner-editable fields.
// A quotaOnly change reads only the effective daily limit: it never reads,
// seeds or stores remembered recipients, nor stores a policy.
func withPolicy(ctx context.Context, cfg bridge.ForwardConfig, login string, quotaOnly bool, change func(*Policy, *bolt.Bucket) error) error {
	if !bridge.ValidForwardMailbox(login) {
		return ErrUnavailable
	}

	return update(ctx, cfg.StateDir, false, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return ErrUnavailable
		}
		checksum, err := stateChecksum(b)
		if err != nil || !bytes.Equal(checksum, b.Get([]byte(checksumKey))) {
			return ErrUnavailable
		}

		policies, err := tx.CreateBucketIfNotExists([]byte(policyBucket))
		if err != nil {
			return err
		}
		key := accountKey(login)
		record := policies.Get(key[:])
		policy := Policy{DailyLimit: bridge.DefaultForwardDailyLimit, Version: uint64(tx.ID())}
		switch {
		case record != nil && quotaOnly:
			// Read only the stored limit; the recipient list stays opaque.
			var stored struct{ DailyLimit int }
			err = json.Unmarshal(record, &stored)
			policy.DailyLimit = stored.DailyLimit
		case record != nil:
			err = json.Unmarshal(record, &policy)
		case cfg.DailyLimit != nil:
			policy.DailyLimit = *cfg.DailyLimit
		}
		if err != nil || policy.DailyLimit < 1 || policy.DailyLimit > bridge.MaxForwardDailyLimit {
			return ErrUnavailable
		}
		if record == nil && !quotaOnly {
			for _, recipient := range cfg.RememberedRecipients {
				address, ok := bridge.CanonicalForwardMailbox(recipient)
				if !ok || policy.allow(address) != nil {
					return ErrUnavailable
				}
			}
		}
		if len(policy.RememberedRecipients) > bridge.MaxRememberedRecipients {
			return ErrUnavailable
		}

		if err := change(&policy, policies); err != nil {
			return err
		}

		encoded, err := json.Marshal(policy)
		if err == nil && !quotaOnly && !bytes.Equal(encoded, record) {
			err = policies.Put(key[:], encoded)
		}
		if err != nil {
			return err
		}

		checksum, err = stateChecksum(b)
		if err == nil && !bytes.Equal(checksum, b.Get([]byte(checksumKey))) {
			err = b.Put([]byte(checksumKey), checksum)
		}
		return err
	})
}

// An owner forget suppresses learning from earlier forms for this recipient alone.
func forgetKey(login, address string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.ToLower(login) + "\x00" + address))
}

func Inspect(cfg bridge.ForwardConfig, login string) (Policy, error) {
	var policy Policy
	err := withPolicy(context.Background(), cfg, login, false, func(p *Policy, _ *bolt.Bucket) error {
		policy = *p
		return nil
	})
	return policy, err
}

func SetLimit(cfg bridge.ForwardConfig, login string, limit int) error {
	if limit < 1 || limit > bridge.MaxForwardDailyLimit {
		return ErrUnavailable
	}

	return withPolicy(context.Background(), cfg, login, false, func(p *Policy, _ *bolt.Bucket) error {
		p.DailyLimit = limit
		return nil
	})
}

func Allow(cfg bridge.ForwardConfig, login, recipient string) error {
	address, ok := bridge.CanonicalForwardMailbox(recipient)
	if !ok {
		return ErrUnavailable
	}

	return withPolicy(context.Background(), cfg, login, false, func(p *Policy, _ *bolt.Bucket) error {
		return p.allow(address)
	})
}

func Forget(cfg bridge.ForwardConfig, login, recipient string) error {
	address, ok := bridge.CanonicalForwardMailbox(recipient)
	if !ok {
		return ErrUnavailable
	}

	return withPolicy(context.Background(), cfg, login, false, func(p *Policy, policies *bolt.Bucket) error {
		if i := slices.Index(p.RememberedRecipients, address); i >= 0 {
			p.RememberedRecipients = slices.Delete(p.RememberedRecipients, i, i+1)
		}

		key := forgetKey(login, address)
		return policies.Put(key[:], binary.BigEndian.AppendUint64(nil, p.Version))
	})
}

func Learn(cfg bridge.ForwardConfig, login, recipient string, version uint64) error {
	if !cfg.AutoRememberEnabled() {
		return nil
	}
	address, ok := bridge.CanonicalForwardMailbox(recipient)
	if !ok {
		return ErrUnavailable
	}

	return withPolicy(context.Background(), cfg, login, false, func(p *Policy, policies *bolt.Bucket) error {
		key := forgetKey(login, address)
		if value := policies.Get(key[:]); value != nil && binary.BigEndian.Uint64(value) > version {
			return nil
		}
		return p.allow(address)
	})
}
