package bridge

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

type searchPageSession struct {
	boundedSearchSession
	snapshot mailboxSnapshot
	uids     []uint32
}

func (session *searchPageSession) Examine(context.Context, string) (mailboxSnapshot, error) {
	return session.snapshot, nil
}

func (session *searchPageSession) UIDSearchWindow(context.Context, SearchQuery, uidWindow, int) ([]uint32, error) {
	return session.uids, nil
}

func TestSearchMailPageReportsUnsearchedMailboxRange(t *testing.T) {
	session := &searchPageSession{
		snapshot: mailboxSnapshot{UIDNext: searchWindowWidth + 2, UIDValidity: 9001},
		uids:     []uint32{2},
	}
	session.metadata = []MessageMetadata{{Subject: "match", uid: 2}}
	adapter := newBoundedSearchAdapter(session, defaultMaxOutputBytes)

	page, err := adapter.SearchMailPage(context.Background(), SearchQuery{Mailbox: "INBOX"})
	if err != nil {
		t.Fatalf("SearchMailPage: %v", err)
	}
	if len(page.Messages) != 1 || !page.Truncated {
		t.Fatalf("page = %#v, want one message and truncated=true", page)
	}
}

func TestSearchMailPageReportsCompleteMailboxScan(t *testing.T) {
	session := &searchPageSession{
		snapshot: mailboxSnapshot{UIDNext: 2, UIDValidity: 9001},
		uids:     []uint32{1},
	}
	session.metadata = []MessageMetadata{{Subject: "match", uid: 1}}
	adapter := newBoundedSearchAdapter(session, defaultMaxOutputBytes)

	page, err := adapter.SearchMailPage(context.Background(), SearchQuery{Mailbox: "INBOX"})
	if err != nil {
		t.Fatalf("SearchMailPage: %v", err)
	}
	if len(page.Messages) != 1 || page.Truncated {
		t.Fatalf("page = %#v, want one message and truncated=false", page)
	}
}

// sparseSearchSession finds nothing, taking delay per SEARCH as Bridge does
// when a text filter scans each window's bodies.
type sparseSearchSession struct {
	boundedSearchSession
	delay   time.Duration
	windows []uidWindow
}

func (session *sparseSearchSession) UIDSearchWindow(ctx context.Context, _ SearchQuery, window uidWindow, _ int) ([]uint32, error) {
	session.windows = append(session.windows, window)
	select {
	case <-time.After(session.delay):
		return nil, nil
	case <-ctx.Done():
		return nil, mapIMAPError(ctx, ctx.Err())
	}
}

func TestSparseResumeNeeded(t *testing.T) {
	t.Run("Steady", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session := &sparseSearchSession{}
			session.snapshot = mailboxSnapshot{UIDNext: 3001, UIDValidity: 9001, Messages: 3000}
			adapter := newBoundedSearchAdapter(session, defaultMaxOutputBytes)
			adapter.config.IMAP.CommandTimeoutMs = 5000
			query := SearchQuery{Mailbox: "INBOX", Text: "invoice", Attachments: true}

			for range 2 {
				page, err := adapter.SearchMailPage(context.Background(), query)
				if err != nil || !page.Truncated {
					t.Fatalf("fast empty page = %#v, %v; want truncated page", page, err)
				}
				query.Cursor = page.NextCursor
			}

			session.delay = 800 * time.Millisecond
			session.windows = nil
			began := time.Now()
			page, err := adapter.SearchMailPage(context.Background(), query)
			if err != nil {
				t.Fatalf("slow empty page after %d SEARCHes in %v: %v; want truncated page with cursor", len(session.windows), time.Since(began), err)
			}
			if elapsed := time.Since(began); elapsed >= 5*time.Second || !page.Truncated || page.NextCursor == "" || len(session.windows) != 5 {
				t.Fatalf("slow empty page = %#v after %d SEARCHes in %v; want truncated after 5 before 5s", page, len(session.windows), elapsed)
			}

			session.delay, session.windows = 0, nil
			query.Cursor = page.NextCursor
			if _, err := adapter.SearchMailPage(context.Background(), query); err != nil {
				t.Fatalf("resumed SearchMailPage: %v", err)
			}
			if session.windows[0].End != 900 {
				t.Fatalf("resumed first window = %+v, want End 900", session.windows[0])
			}
		})
	})
}
