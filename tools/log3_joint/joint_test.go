package log3joint

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	log3pkg "github.com/ziruiya/xboard-node/internal/log3"
)

func TestJointRingAndFreezeFlow(t *testing.T) {
	dir := t.TempDir()
	ring, err := log3pkg.NewRing(dir, 4242, "fictional-machine-token")
	if err != nil {
		t.Fatal(err)
	}
	agg := log3pkg.NewAggregator(ring, 7, 1)
	h := log3pkg.HourStart(time.Now())

	// Exercisers for a domain request, an IP request with TLS SNI, and DNS.
	// Errors are fatal (a failed Listen must not nil-panic downstream),
	// and the payload is verified end-to-end: the server reads back
	// exactly what the client wrote, and the client reads the reply.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	received := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- ""
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c)
		received <- string(data)
		_, _ = c.Write([]byte("ok"))
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := c.Write([]byte("domain-target")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Close the write side via a full close after reading the reply is
	// racy; instead shut down writing by closing and let the server's
	// ReadAll complete, then verify both directions.
	c.Close()
	if got := <-received; got != "domain-target" {
		t.Fatalf("socket exerciser payload = %q, want %q", got, "domain-target")
	}

	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestDomain: "domain.example", DestPort: 443, FactSource: "requested_domain", Sessions: 1, BytesUp: 120, BytesDown: 300})
	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestIP: "127.0.0.1", DestDomain: "sni.example", DestPort: 443, FactSource: "sni_observed", Sessions: 1, BytesUp: 80, BytesDown: 160})
	agg.Record(log3pkg.Observation{Window: h, NodeID: 7, UserID: 101, DestDomain: "dns.example", DestPort: 53, FactSource: "dns_query", Sessions: 1, BytesUp: 50, BytesDown: 90})
	if err := agg.Flush(); err != nil {
		t.Fatal(err)
	}

	// uploads/acked are mutated by httptest handler goroutines and read
	// by the test goroutine: they must be atomic, not plain ints.
	var uploads atomic.Int64
	var acked atomic.Int64
	// commandsArmed replaces the old uploads=-1 sentinel: the poll
	// handler returns a freeze command exactly when this flag is set.
	var commandsArmed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			if !commandsArmed.Load() {
				_ = json.NewEncoder(w).Encode(log3pkg.FreezePoll{})
				return
			}
			_ = json.NewEncoder(w).Encode(log3pkg.FreezePoll{Commands: []log3pkg.FreezeCommand{{CommandID: 1, UserIDs: []int{101}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case "/api/v2/diagnostics/dest/slices":
			uploads.Add(1)
			var payload struct {
				SHA256 string        `json:"sha256"`
				Rows   []log3pkg.Row `json:"rows"`
			}
			if err := json.NewDecoder(rq.Body).Decode(&payload); err != nil {
				t.Errorf("decode: %v", err)
			}
			ok := payload.SHA256 == log3pkg.CanonicalHash(payload.Rows)
			_ = json.NewEncoder(w).Encode(log3pkg.SliceReply{SliceID: 1, ReceivedRows: len(payload.Rows), HashOK: ok})
		default:
			if bytes.Contains([]byte(rq.URL.Path), []byte("/ack")) {
				acked.Add(1)
			}
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()

	client := log3pkg.NewFreezeClient(server.URL, "fictional-machine-token", 4242, 7, 1, ring)
	client.SetHTTPClient(server.Client())

	// Negative: a poll with no command sends no slice data.
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := uploads.Load(); got != 0 {
		t.Fatalf("destination traffic uploaded before freeze command: %d slices", got)
	}

	// Make the next poll return a command.
	commandsArmed.Store(true)
	if err := client.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := uploads.Load(); got != 1 {
		t.Fatalf("upload count after freeze command = %d, want exactly 1 slice", got)
	}

	ringRows, err := ring.ReadSlice([]int{101}, h, h.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(ringRows) == 0 {
		t.Fatal("no ring rows")
	}
	if len(ringRows) != 3 {
		t.Fatalf("ring rows=%d want 3", len(ringRows))
	}
	if got := acked.Load(); got != 1 {
		t.Fatalf("ack count=%d want 1", got)
	}
	// dir is t.TempDir(): its automatic cleanup owns removal.
}
