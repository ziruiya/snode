package diagnostics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// F-N-08-15: a rewound clock must not subtract concurrency-time
// already accounted into userWindow.area.
func TestR2P3019AccountIgnoresNegativeDelta(t *testing.T) {
	u := &userWindow{active: 2, last: testBase}
	u.account(testBase.Add(10 * time.Second))
	if u.area != 20*time.Second {
		t.Fatalf("area after forward account = %v, want 20s", u.area)
	}
	u.account(testBase) // rewind to before the last account point
	if u.area != 20*time.Second {
		t.Fatalf("area after rewound account = %v, want 20s (negative delta must contribute zero)", u.area)
	}
	if !u.last.Equal(testBase) {
		t.Fatalf("last = %v, want rewound %v", u.last, testBase)
	}
}

// F-N-08-18: nil-receiver SetGeneration/Run must return, not panic.
// F-N-08-24: a zero-value Session (nil collector) must be safe on
// the Bytes/Close paths.
func TestR2P3019NilReceiverAndZeroSessionGuards(t *testing.T) {
	var c *Collector
	generation := uint64(3)
	c.SetGeneration(&generation)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.Run(ctx)

	zero := &Session{}
	zero.Bytes(1024, true)
	zero.Close(false)
	zero.CloseWithReason(ReasonDialFail)
	var nilSession *Session
	nilSession.Close(false)
	nilSession.closeWithFacts(testBase, false, ReasonEstablished)
	nilSession.recordBytes(testBase, 1, true)
}

// F-N-08-21/22: more than one variadic port is a caller bug and
// must fail closed (nil session), never silently keep ports[0].
func TestR2P3019OpenRejectsMultiplePorts(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	dst := netip.MustParseAddr("198.51.100.1")

	c, _ := testCollector(t)
	if s := c.open(testBase.Add(time.Second), 1001, src, dst, false, 443, 8443); s != nil {
		t.Fatal("open with two ports returned a session, want nil")
	}
	if s := c.open(testBase.Add(time.Second), 1001, src, dst, false, 443); s == nil {
		t.Fatal("open with one port returned nil")
	}

	live := NewCollector(&Channel{queue: newReportQueue(), forensicQueue: newReportQueue()}, testTable(t), 9)
	generation := uint64(7)
	live.SetGeneration(&generation)
	if !live.enabled {
		t.Fatal("live collector not enabled")
	}
	if s := live.Open(1001, src, dst, false, 443, 8443); s != nil {
		t.Fatal("Open with two ports returned a session, want nil")
	}
	s := live.Open(1001, src, dst, false, 443)
	if s == nil {
		t.Fatal("Open with one port returned nil")
	}
	s.Close(false)
}

// F-N-08-27/28: seal must emit Users sorted by user id and Auth
// sorted by (protocol, result), independent of map iteration order.
func TestR2P3019SealSortsUsersAndAuth(t *testing.T) {
	c, channel := testCollector(t)
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.7")
	for _, id := range []int{1003, 1001, 1002} {
		if s := c.open(testBase.Add(time.Second), id, src, dst, false, 443); s == nil {
			t.Fatalf("open user %d returned nil", id)
		}
	}
	c.unauthenticated(testBase.Add(2*time.Second), "vless", "normal_close", false)
	c.unauthenticated(testBase.Add(2*time.Second), "hysteria", "policy_close", false)
	c.unauthenticated(testBase.Add(2*time.Second), "hysteria", "dial_fail", true)
	c.unauthenticated(testBase.Add(2*time.Second), "trojan", "normal_close", false)

	c.mu.Lock()
	c.seal(testBase.Add(windowSize))
	c.mu.Unlock()
	r := drainReport(t, channel)
	wantUsers := []int{1001, 1002, 1003}
	if len(r.Users) != len(wantUsers) {
		t.Fatalf("sealed users = %d, want %d", len(r.Users), len(wantUsers))
	}
	for i, want := range wantUsers {
		if r.Users[i].UserID != want {
			t.Fatalf("Users[%d].UserID = %d, want %d (sorted)", i, r.Users[i].UserID, want)
		}
	}
	wantAuth := []authKey{
		{protocol: "hysteria", result: "dial_fail"},
		{protocol: "hysteria", result: "policy_close"},
		{protocol: "trojan", result: "normal_close"},
		{protocol: "vless", result: "normal_close"},
	}
	if len(r.Auth) != len(wantAuth) {
		t.Fatalf("sealed auth rows = %d, want %d", len(r.Auth), len(wantAuth))
	}
	for i, want := range wantAuth {
		got := authKey{protocol: r.Auth[i].Protocol, result: r.Auth[i].Result}
		if got != want {
			t.Fatalf("Auth[%d] = %v, want %v (sorted by protocol, result)", i, got, want)
		}
	}
}

// F-N-08-05: a malformed ingest body counts as an attempt and a
// decode error, is answered 400, and never lands as an M1 report.
func TestR2P3019FakeIngestRejectsMalformedBody(t *testing.T) {
	ingest := &fakeIngest{}
	req := httptest.NewRequest(http.MethodPost, ingestPath, strings.NewReader("not-json"))
	rec := httptest.NewRecorder()
	ingest.handler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if got := ingest.attemptCount(); got != 1 {
		t.Fatalf("attempts = %d, want 1", got)
	}
	if got := ingest.decodeErrorCount(); got != 1 {
		t.Fatalf("decode errors = %d, want 1", got)
	}
	if got := ingest.landedTotal(); got != 0 {
		t.Fatalf("landed = %d, want 0", got)
	}
	if got := ingest.landedM1Total(); got != 0 {
		t.Fatalf("landed M1 = %d, want 0", got)
	}
}
