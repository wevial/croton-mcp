package bridge

import (
	"context"
	"reflect"
	"testing"
)

func TestReadSelectedFilesEmpty(t *testing.T) {
	adapter, _ := newHeaderAdapter(1)
	identifier := headerTestID(t, adapter, headerTestUIDValidity, headerTestUID)
	dials := 0
	adapter.factory = func(context.Context, *bridgeWorker) (bridgeSession, error) {
		dials++
		return nil, errorCode(CodeBridgeUnreachable)
	}

	// A valid message with no selected part is refused before any Bridge
	// session is requested.
	for _, partIDs := range [][]string{nil, {}} {
		selected, err := adapter.ReadSelectedFiles(context.Background(), identifier, partIDs, nil, 1)
		if CodeOf(err) != CodeInvalidRequest || !reflect.DeepEqual(selected, SelectedFiles{}) {
			t.Fatalf("empty selection = %+v, %v, want %s", selected, err, CodeInvalidRequest)
		}
	}
	if dials != 0 {
		t.Fatalf("an empty selection requested %d Bridge sessions", dials)
	}
}
