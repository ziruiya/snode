package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// F-N-21-4 regression: a first frame that is not auth.success must not
// establish a session.
func TestServeConnectionRejectsUnauthenticatedFirstFrame(t *testing.T) {
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		// The unauthenticated first frame carries a data payload: the
		// client must not process any of it.
		_ = conn.WriteJSON(wsMessage{Event: "sync.config", Data: json.RawMessage(`{"protocol":"vless","server_port":443}`)})
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()

	// Build the client through the real constructor so the test keeps
	// exercising serveConnection against every invariant/default the
	// constructor establishes, instead of a hand-assembled literal
	// that silently drifts from it.
	var eventsMu sync.Mutex
	var events []WSEvent
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c := NewWSClient(wsURL, "test-token", 1,
		WSClientConfig{HandshakeTimeout: 2 * time.Second, StatusInterval: time.Second},
		func(event WSEvent) {
			eventsMu.Lock()
			events = append(events, event)
			eventsMu.Unlock()
		}, nil, nil)
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = c.serveConnection(context.Background(), conn, time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not confirm") {
		t.Fatalf("serveConnection error = %v, want authentication rejection", err)
	}
	if c.session != nil {
		t.Fatal("session must not be established for an unauthenticated peer")
	}
	if c.IsConnected() {
		t.Fatal("client must not report connected for an unauthenticated peer")
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 0 {
		t.Fatalf("unauthenticated first frame produced %d events, want 0: %+v", len(events), events)
	}
}
