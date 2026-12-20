package bridge

import (
	"context"
	"fmt"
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
// window. The stall-th SEARCH since windows was reset, the metadata FETCH of
// stallUID and the structure FETCH of stallStructure wait for their context
// as a stalled Bridge would, and with refuseBatches a structure FETCH of more
// than one UID is refused as malformed.
type sparseSearchSession struct {
	boundedSearchSession
	delay          time.Duration
	windows        []uidWindow
	matches        map[uint32][]uint32
	stall          int
	stallUID       uint32
	stallStructure uint32
	refuseBatches  bool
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
		metadata = append(metadata, MessageMetadata{uid: uid})
	}
	return metadata, nil
}

func (session *sparseSearchSession) fetchUIDStructures(ctx context.Context, uids []uint32) (map[uint32]bodyStructure, error) {
	if session.refuseBatches && len(uids) > 1 {
		return nil, errorCode(CodeIMAPProtocol)
	}
	structures := make(map[uint32]bodyStructure, len(uids))
	for _, uid := range uids {
		if uid == session.stallStructure {
			<-ctx.Done()
			return nil, mapIMAPError(ctx, ctx.Err())
		}
		structures[uid] = &singlePartStructure{Type: "text", Subtype: "plain"}
	}
	return structures, nil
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

	t.Run("StructureStall", func(t *testing.T) {
		// The page reads its first match alone, then the next 16 and the
		// last 3 in batches. A stall on the first batch keeps the first
		// match, and one on the second keeps the first batch too. Matches
		// from 1300 follow an empty window from 1400, which does not count
		// as the first structure.
		for _, top := range []uint32{1400, 1300} {
			dense := []uint32{}
			for uid := top; uid > top-20; uid-- {
				dense = append(dense, uid)
			}
			for _, kept := range []int{1, 17} {
				t.Run(fmt.Sprint(top, kept), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						stalled := dense[kept]
						session := &sparseSearchSession{matches: map[uint32][]uint32{top: dense, stalled: dense[kept:]}}
						adapter, query, opened := sparseResumeCursor(t, session)
						adapter.config.Bounds.MaxSearchResults = len(dense)

						session.stallStructure = stalled
						began := time.Now()
						page, err := adapter.SearchMailPage(context.Background(), query)
						if elapsed := time.Since(began); err != nil || elapsed >= 5*time.Second || !page.Truncated || len(page.Messages) != kept || page.Messages[kept-1].UID != stalled+1 {
							t.Fatalf("stalled page = %d messages, truncated %v, %v after %v; want %d to %d and a cursor before 5s", len(page.Messages), page.Truncated, err, elapsed, top, stalled+1)
						}

						session.stallStructure, session.windows = 0, nil
						query.Cursor = page.NextCursor
						page, err = adapter.SearchMailPage(context.Background(), query)
						found := []uint32{}
						for _, item := range page.Messages {
							found = append(found, item.UID)
						}
						if err != nil || !slices.Equal(found, dense[kept:]) || session.windows[0].End != stalled || *opened != 2 {
							t.Fatalf("resumed page found UIDs %v from window %+v on %d sessions, %v; want %d to %d from End %d on 2", found, session.windows[0], *opened, err, stalled, top-19, stalled)
						}
					})
				})
			}
		}
	})

	t.Run("SlowReconnect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			session := &sparseSearchSession{matches: map[uint32][]uint32{1400: {1400, 1399, 1398}}}
			adapter, query, opened := sparseResumeCursor(t, session)

			// UID 1400 is read alone, the batch after it fails and the fresh
			// LOGIN ends past the reserve, so the page keeps 1400.
			session.refuseBatches = true
			adapter.factory = func(ctx context.Context, _ *bridgeWorker) (bridgeSession, error) {
				*opened++
				select {
				case <-time.After(4900 * time.Millisecond):
					return session, nil
				case <-ctx.Done():
					return nil, mapIMAPError(ctx, ctx.Err())
				}
			}
			page, err := adapter.SearchMailPage(context.Background(), query)
			if err != nil || len(page.Messages) != 1 || page.Messages[0].UID != 1400 || page.Messages[0].HasAttachments == nil || !page.Truncated {
				t.Fatalf("SearchMailPage = %d messages, truncated %v, %v; want UID 1400 decided and a cursor", len(page.Messages), page.Truncated, err)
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
				session.stall = 2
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
