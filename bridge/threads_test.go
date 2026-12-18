package bridge_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wevial/croton-mcp/bridge"
)

func TestBuildThreadLinksReferencesInDeterministicDateOrder(t *testing.T) {
	t.Parallel()

	thread := bridge.BuildThread([]bridge.ThreadMessage{
		{
			Key: "reply",
			Headers: bridge.CanonicalHeaders{
				MessageID:  "<reply@fixture.test>",
				InReplyTo:  "<root@fixture.test>",
				References: []string{"<root@fixture.test>"},
			},
			ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC),
		},
		{
			Key: "root",
			Headers: bridge.CanonicalHeaders{
				MessageID: "<root@fixture.test>",
			},
			ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC),
		},
	}, bridge.ThreadOptions{})

	if len(thread.Nodes) != 2 {
		t.Fatalf("node count = %d, want 2", len(thread.Nodes))
	}

	if thread.Nodes[0].Key != "root" || thread.Nodes[0].Depth != 0 || thread.Nodes[0].ParentKey != "" {
		t.Errorf("root node = %+v", thread.Nodes[0])
	}

	if thread.Nodes[1].Key != "reply" || thread.Nodes[1].Depth != 1 || thread.Nodes[1].ParentKey != "root" {
		t.Errorf("reply node = %+v", thread.Nodes[1])
	}

	if thread.Truncation.Any() {
		t.Errorf("unexpected truncation: %+v", thread.Truncation)
	}
}

func TestBuildThreadRecordsMissingParentsAndBreaksCycles(t *testing.T) {
	t.Parallel()

	thread := bridge.BuildThread([]bridge.ThreadMessage{
		{
			Key:        "a",
			Headers:    bridge.CanonicalHeaders{MessageID: "<a@fixture.test>", References: []string{"<b@fixture.test>"}},
			ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC),
		},
		{
			Key:        "b",
			Headers:    bridge.CanonicalHeaders{MessageID: "<b@fixture.test>", References: []string{"<a@fixture.test>"}},
			ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC),
		},
		{
			Key:        "orphan",
			Headers:    bridge.CanonicalHeaders{MessageID: "<orphan@fixture.test>", InReplyTo: "<missing@fixture.test>"},
			ReceivedAt: time.Date(2026, time.August, 6, 12, 2, 0, 0, time.UTC),
		},
	}, bridge.ThreadOptions{})

	if !thread.Truncation.ThreadCycle {
		t.Errorf("truncation = %+v, want cycle metadata", thread.Truncation)
	}

	if thread.Nodes[1].ParentKey != "" || thread.Nodes[2].MissingParentID != "<missing@fixture.test>" {
		t.Errorf("cycle/missing-parent resolution = %+v", thread.Nodes)
	}
}

func TestBuildThreadCapsDepthAndMessageCount(t *testing.T) {
	t.Parallel()

	thread := bridge.BuildThread([]bridge.ThreadMessage{
		{Key: "one", Headers: bridge.CanonicalHeaders{MessageID: "<one@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)},
		{Key: "two", Headers: bridge.CanonicalHeaders{MessageID: "<two@fixture.test>", InReplyTo: "<one@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC)},
		{Key: "three", Headers: bridge.CanonicalHeaders{MessageID: "<three@fixture.test>", InReplyTo: "<two@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 2, 0, 0, time.UTC)},
	}, bridge.ThreadOptions{Limits: bridge.NormalizeLimits{MaxThreadDepth: 1}})

	if !thread.Truncation.ThreadDepth || thread.Nodes[2].ParentKey != "" {
		t.Errorf("depth cap result = %+v, truncation = %+v", thread.Nodes, thread.Truncation)
	}

	countCapped := bridge.BuildThread([]bridge.ThreadMessage{
		{Key: "z", Headers: bridge.CanonicalHeaders{MessageID: "<z@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 2, 0, 0, time.UTC)},
		{Key: "a", Headers: bridge.CanonicalHeaders{MessageID: "<a@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)},
		{Key: "m", Headers: bridge.CanonicalHeaders{MessageID: "<m@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC)},
	}, bridge.ThreadOptions{Limits: bridge.NormalizeLimits{MaxThreadMessages: 2}})

	if !countCapped.Truncation.ThreadMessages || len(countCapped.Nodes) != 2 || countCapped.Nodes[0].Key != "a" || countCapped.Nodes[1].Key != "m" {
		t.Errorf("count cap result = %+v, truncation = %+v", countCapped.Nodes, countCapped.Truncation)
	}
}

func TestBuildThreadSelectsGloballyEarliestMessages(t *testing.T) {
	const messageCount = 1_000
	messages := make([]bridge.ThreadMessage, messageCount)
	for index := range messages {
		messages[index] = bridge.ThreadMessage{
			Key:        fmt.Sprintf("message-%05d", index),
			ReceivedAt: time.Unix(int64(messageCount-index), 0),
		}
	}

	thread := bridge.BuildThread(messages, bridge.ThreadOptions{Limits: bridge.NormalizeLimits{MaxThreadMessages: 10}})

	if len(thread.Nodes) != 10 || thread.Nodes[0].Key != "message-00999" || thread.Nodes[9].Key != "message-00990" {
		t.Errorf("globally earliest selection = %+v", thread.Nodes)
	}
	if messages[0].Key != "message-00000" {
		t.Errorf("BuildThread reordered its input: first key %q", messages[0].Key)
	}
}

func TestBuildThreadUsesFirstDateOrderedDuplicateMessageID(t *testing.T) {
	t.Parallel()

	thread := bridge.BuildThread([]bridge.ThreadMessage{
		{Key: "later", Headers: bridge.CanonicalHeaders{MessageID: "<duplicate@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC)},
		{Key: "first", Headers: bridge.CanonicalHeaders{MessageID: "<duplicate@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)},
		{Key: "reply", Headers: bridge.CanonicalHeaders{MessageID: "<reply@fixture.test>", InReplyTo: "<duplicate@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 2, 0, 0, time.UTC)},
	}, bridge.ThreadOptions{})

	if thread.Nodes[2].ParentKey != "first" {
		t.Errorf("duplicate-ID parent = %q, want first date-ordered occurrence", thread.Nodes[2].ParentKey)
	}
}

func TestBuildThreadKeepsNearestReferencesWhenCapped(t *testing.T) {
	t.Parallel()

	thread := bridge.BuildThread([]bridge.ThreadMessage{
		{Key: "root", Headers: bridge.CanonicalHeaders{MessageID: "<root@fixture.test>"}, ReceivedAt: time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)},
		{Key: "reply", Headers: bridge.CanonicalHeaders{MessageID: "<reply@fixture.test>", References: []string{"<missing@fixture.test>", "<root@fixture.test>"}}, ReceivedAt: time.Date(2026, time.August, 6, 12, 1, 0, 0, time.UTC)},
	}, bridge.ThreadOptions{Limits: bridge.NormalizeLimits{MaxReferenceCount: 1}})

	if !thread.Truncation.References || thread.Nodes[1].ParentKey != "root" {
		t.Errorf("reference cap result = %+v, truncation = %+v", thread.Nodes, thread.Truncation)
	}
}

func TestThreadSeedsPrioritizeTheMessageAndNearestParents(t *testing.T) {
	t.Parallel()

	var references []string
	for index := range 9 {
		references = append(references, fmt.Sprintf("<ancestor-%d@fixture.test>", index))
	}
	// Unusable nearest IDs take no seed slot.
	references = append(references, "<parent@fixture.test>", "<too-long-"+strings.Repeat("x", 256)+"@fixture.test>", "<with space@fixture.test>")
	seeds, cut := bridge.ThreadSeeds(bridge.CanonicalHeaders{MessageID: "<self@fixture.test>", InReplyTo: "<parent@fixture.test>", References: references})

	want := []string{"<self@fixture.test>", "<parent@fixture.test>", "<ancestor-8@fixture.test>", "<ancestor-7@fixture.test>",
		"<ancestor-6@fixture.test>", "<ancestor-5@fixture.test>", "<ancestor-4@fixture.test>", "<ancestor-3@fixture.test>"}
	if !cut || !slices.Equal(seeds, want) {
		t.Errorf("seeds = %v, cut = %v; want %v and a cut", seeds, cut, want)
	}

	if seeds, cut := bridge.ThreadSeeds(bridge.CanonicalHeaders{MessageID: "<self@fixture.test>"}); cut || !slices.Equal(seeds, []string{"<self@fixture.test>"}) {
		t.Errorf("single seed = %v, cut = %v", seeds, cut)
	}
	if seeds, cut := bridge.ThreadSeeds(bridge.CanonicalHeaders{MessageID: "<not a msg-id>"}); !cut || seeds != nil {
		t.Errorf("unusable seeds = %v, cut = %v; want none and a cut", seeds, cut)
	}
}
