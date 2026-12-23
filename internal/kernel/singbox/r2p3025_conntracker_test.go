package singbox

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

// CloseByID is a policy-driven close: the tracked connection must be
// marked policyClose before Close so diagnostics record ReasonPolicy,
// exactly as CloseByUUID and SetUserMap revocation already do.
func TestR2P3025CloseByIDMarksPolicyClose(t *testing.T) {
	tracker := NewConnTracker()
	tracked := &trackedConn{Conn: &testConn{}, tracker: tracker, connID: "sb-test-closebyid"}
	tracker.connMap[tracked.connID] = connRef{uuid: "uuid-1", conn: tracked}
	if !tracker.CloseByID(tracked.connID) {
		t.Fatal("CloseByID returned false for a registered connection")
	}
	if !tracked.policyClose.Load() {
		t.Fatal("CloseByID did not mark the connection as policy-closed")
	}
	if tracker.CloseByID("sb-missing") {
		t.Fatal("CloseByID returned true for an unknown id")
	}
}

// A trackedConn constructed without a tracker (as several diagnostic
// tests do) must Close without panicking.
func TestR2P3025TrackedConnCloseNilTracker(t *testing.T) {
	tracked := &trackedConn{Conn: &testConn{}}
	if err := tracked.Close(); err != nil {
		t.Fatalf("Close with nil tracker: %v", err)
	}
}

// Same nil-tracker guard for the UDP wrapper.
func TestR2P3025TrackedPacketConnCloseNilTracker(t *testing.T) {
	tracked := &trackedPacketConn{PacketConn: &handshakePacketConn{}}
	if err := tracked.Close(); err != nil {
		t.Fatalf("Close with nil tracker: %v", err)
	}
}

// SetUserMap must reclaim a removed user's stats once its connections
// have drained, keep them while connections are live, and keep a
// traffic counter that still holds unreported bytes.
func TestR2P3025SetUserMapReclaimsDrainedUsers(t *testing.T) {
	tracker := NewConnTracker()
	tracker.SetUserMap(map[string]int{"uuid-a": 1, "uuid-b": 2})
	if len(tracker.users) != 2 {
		t.Fatalf("users after initial SetUserMap: got %d, want 2", len(tracker.users))
	}

	// User 1 still has a live connection: stats must be kept.
	tracker.users[1].addConn("10.0.0.1")
	// User 2 has accumulated traffic: counter is the accounting record.
	tracker.traffic.forUser(2).upload.Add(500)

	tracker.SetUserMap(map[string]int{})
	if _, ok := tracker.users[1]; !ok {
		t.Fatal("user 1 stats reclaimed while a connection is still live")
	}
	if _, ok := tracker.users[2]; ok {
		t.Fatal("user 2 stats not reclaimed after drain")
	}
	if _, ok := tracker.traffic.users[2]; !ok {
		t.Fatal("user 2 traffic counter reclaimed despite holding unreported bytes")
	}
	if _, ok := tracker.traffic.users[1]; !ok {
		t.Fatal("user 1 traffic counter reclaimed while its stats are live")
	}

	// Once user 1 drains, the next SetUserMap reclaims its stats and
	// its (zero-byte) traffic counter.
	tracker.users[1].removeConn("10.0.0.1")
	tracker.SetUserMap(map[string]int{})
	if _, ok := tracker.users[1]; ok {
		t.Fatal("user 1 stats not reclaimed after drain")
	}
	if _, ok := tracker.traffic.users[1]; ok {
		t.Fatal("user 1 zero-byte traffic counter not reclaimed after drain")
	}
}

// The sniffed metadata fields are read directly off the concrete
// adapter.InboundContext struct (compile-time checked), preserving the
// normalisation the old reflection-based extraction applied.
func TestR2P3025MetadataFieldsDirect(t *testing.T) {
	md := adapter.InboundContext{Domain: "Example.COM.", Protocol: "DNS"}
	if got := metadataDomain(md); got != "example.com" {
		t.Errorf("metadataDomain: got %q, want example.com", got)
	}
	if got := metadataProtocol(md); got != "dns" {
		t.Errorf("metadataProtocol: got %q, want dns", got)
	}
	empty := adapter.InboundContext{}
	if metadataDomain(empty) != "" || metadataProtocol(empty) != "" {
		t.Error("zero InboundContext must yield empty domain/protocol")
	}
}
