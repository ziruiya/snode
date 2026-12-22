package panel

// R2-P2-033 (N-24) F-N-24-40 discriminating test, kept in its own file
// because it exercises the new dispatcher type directly.

import (
	"encoding/json"
	"testing"
	"time"
)

// F-N-24-40: handleMessage (the read goroutine's entry point) must
// return promptly even when the onEvent callback blocks, and the event
// must still be delivered once the callback unblocks.
func TestN24BlockedCallbackDoesNotStallReaderPath(t *testing.T) {
	release := make(chan struct{})
	delivered := make(chan struct{}, 1)
	client := NewWSClient("ws://127.0.0.1:1", "t", 1, WSClientConfig{}, func(WSEvent) {
		<-release
		delivered <- struct{}{}
	}, nil, nil)
	dispatcher := newWSEventDispatcher(client.onEvent)
	dispatcher.start()
	defer dispatcher.close()
	client.dispatcherMu.Lock()
	client.dispatcher = dispatcher
	client.dispatcherMu.Unlock()
	defer func() {
		client.dispatcherMu.Lock()
		client.dispatcher = nil
		client.dispatcherMu.Unlock()
	}()

	data, _ := json.Marshal(syncConfigPayload{Config: NodeConfig{Protocol: "vless", ServerPort: 443}})
	done := make(chan struct{})
	go func() {
		client.handleMessage(wsMessage{Event: WSEventSyncConfig, Data: data})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleMessage blocked behind a blocked onEvent callback")
	}
	close(release)
	select {
	case <-delivered:
	case <-time.After(2 * time.Second):
		t.Fatal("event not delivered after callback unblocked")
	}
}
