package bridge

import (
	"context"
	"slices"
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
// when a text filter scans each window's bodies, unless matches answers the
// window. The stall-th SEARCH since windows was reset, and the metadata FETCH
// of stallUID, wait for their context as a stalled Bridge would.
type sparseSearchSession struct {
	boundedSearchSession
	delay    time.Duration
	windows  []uidWindow
	matches  map[uint32][]uint32
	stall    int
	stallUID uint32
	aborts   int
}

func (session *sparseSearchSession) UIDSearchWindow(ctx context.Context, _ SearchQuery, window uidWindow, _ int) ([]uint32, error) {
	session.windows = append(session.windows, window)
	delay := session.delay
	if len(session.windows) == session.stall {
		delay = time.Hour
	}
	select {
	case <-time.After(delay):
		return session.matches[window.End], nil
	case <-ctx.Done():
		return nil, mapIMAPError(ctx, ctx.Err())
	}
}

func (session *sparseSearchSession) UIDFetchMetadata(ctx context.Context, _ string, uids []uint32, _ int) ([]MessageMetadata, error) {
	metadata := make([]MessageMetadata, 0, len(uids))
	for _, uid := range uids {
		if uid == session.stallUID {
			<-ctx.Done()
			return nil, mapIMAPError(ctx, ctx.Err())
		}
		metadata = append(metadata, MessageMetadata{Subject: "Synthetic match", uid: uid})
	}
	return metadata, nil
}

func (session *sparseSearchSession) fetchUIDStructure(context.Context, uint32) (bodyStructure, error) {
	return &singlePartStructure{Type: "text", Subtype: "plain"}, nil
}

func (session *sparseSearchSession) Abort() error {
	session.aborts++
	return nil
}

// sparseResumeCursor follows two fast empty pages from UIDNEXT 3001 with a
// 5s budget, so the returned query resumes at UID 1401, and counts the
// sessions the adapter opens.
func sparseResumeCursor(t *testing.T, session *sparseSearchSession) (*Adapter, SearchQuery, *int) {
	t.Helper()
	session.snapshot = mailboxSnapshot{UIDNext: 3001, UIDValidity: 9001, Messages: 3000}
	adapter := newBoundedSearchAdapter(session, defaultMaxOutputBytes)
	adapter.config.IMAP.CommandTimeoutMs = 5000
	adapter.config.Bounds.MaxSearchResults = 10
	opened := 0
	adapter.factory = func(context.Context, *bridgeWorker) (bridgeSession, error) {
		opened++
		return session, nil
	}
	query := SearchQuery{Mailbox: "INBOX", Text: "invoice", Attachments: true}

	for range 2 {
		page, err := adapter.SearchMailPage(context.Background(), query)
		if err != nil || !page.Truncated {
			t.Fatalf("fast empty page = %#v, %v; want truncated page", page, err)
		}
		query.Cursor = page.NextCursor
	}
	session.windows = nil
	return adapter, query, &opened
}

func TestSparseResumeNeeded(t *testing.T) {
	t.Run("Steady", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session := &sparseSearchSession{}
			adapter, query, _ := sparseResumeCursor(t, session)

			session.delay = 800 * time.Millisecond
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

	t.Run("Stall", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session := &sparseSearchSession{}
			adapter, query, opened := sparseResumeCursor(t, session)

			session.delay, session.stall = time.Millisecond, 3
			began := time.Now()
			page, err := adapter.SearchMailPage(context.Background(), query)
			if elapsed := time.Since(began); err != nil || elapsed >= 5*time.Second || !page.Truncated || page.NextCursor == "" || len(page.Messages) != 0 {
				t.Fatalf("stalled page = %#v, %v after %v; want empty truncated page with cursor before 5s", page, err, elapsed)
			}
			if session.aborts != 1 {
				t.Fatalf("stalled session aborts = %d, want 1", session.aborts)
			}

			session.stall, session.windows = 0, nil
			query.Cursor = page.NextCursor
			if _, err := adapter.SearchMailPage(context.Background(), query); err != nil {
				t.Fatalf("resumed SearchMailPage: %v", err)
			}
			if *opened != 2 || session.windows[0].End != 1200 {
				t.Fatalf("resumed on session %d at window %+v, want session 2 at End 1200", *opened, session.windows[0])
			}
		})
	})

	t.Run("Matches", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session := &sparseSearchSession{matches: map[uint32][]uint32{1400: {1350}, 1300: {1250}}}
			adapter, query, opened := sparseResumeCursor(t, session)

			session.stallUID = 1250
			began := time.Now()
			page, err := adapter.SearchMailPage(context.Background(), query)
			if elapsed := time.Since(began); err != nil || elapsed >= 5*time.Second || !page.Truncated || page.NextCursor == "" {
				t.Fatalf("stalled page = %#v, %v after %v; want truncated page with cursor before 5s", page, err, elapsed)
			}
			uids := func(page SearchPage) []uint32 {
				found := []uint32{}
				for _, item := range page.Messages {
					found = append(found, item.UID)
				}
				return found
			}
			if found := uids(page); !slices.Equal(found, []uint32{1350}) {
				t.Fatalf("stalled page found UIDs %v, want only 1350", found)
			}

			session.stallUID = 0
			query.Cursor = page.NextCursor
			page, err = adapter.SearchMailPage(context.Background(), query)
			if err != nil {
				t.Fatalf("resumed SearchMailPage: %v", err)
			}
			if found := uids(page); !slices.Equal(found, []uint32{1250}) || *opened != 2 {
				t.Fatalf("resumed page found UIDs %v on %d sessions, want only 1250 on 2", found, *opened)
			}
		})
	})

	t.Run("Failures", func(t *testing.T) {
		tests := []struct {
			name  string
			setup func(*sparseSearchSession, context.CancelFunc)
			code  string
		}{
			{name: "first SEARCH timeout", code: CodeCommandTimedOut, setup: func(session *sparseSearchSession, _ context.CancelFunc) {
				session.stall = 1
			}},
			{name: "cancellation after progress", code: CodeOperationCanceled, setup: func(session *sparseSearchSession, cancel context.CancelFunc) {
				session.delay, session.stall = time.Millisecond, 2
				time.AfterFunc(time.Second, cancel)
			}},
			{name: "duplicate SEARCH UID", code: CodeIMAPProtocol, setup: func(session *sparseSearchSession, _ context.CancelFunc) {
				session.delay, session.matches = time.Millisecond, map[uint32][]uint32{1300: {1250, 1250}}
			}},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					session := &sparseSearchSession{}
					adapter, query, _ := sparseResumeCursor(t, session)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()

					test.setup(session, cancel)
					page, err := adapter.SearchMailPage(ctx, query)
					if CodeOf(err) != test.code || page.Messages != nil || page.Truncated || page.NextCursor != "" {
						t.Fatalf("SearchMailPage = %#v, %v; want %q and no page", page, err, test.code)
					}
				})
			})
		}
	})
}
