package singbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
	"github.com/ziruiya/xboard-node/internal/tracker"
)

func TestRoutingReloadForwardsAndSettlesTraffic(t *testing.T) {
	first := routingTestEcho(t)
	second := routingTestEcho(t)

	spec := model.NodeSpec{Protocol: "socks"}
	users := []model.UserSpec{{ID: 1, UUID: "loopback-user"}}
	dir := t.TempDir()
	cache := filepath.Join(dir, "cache.db")
	custom := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(custom, fmt.Appendf(nil, `{"experimental":{"cache_file":{"enabled":true,"path":%q}}}`, cache), 0600); err != nil {
		t.Fatal(err)
	}
	// FIX2-N1: the loopback allow rules are local-operator routes
	// (kcfg.CustomRoute), the only source that precedes the private block.
	// F-N-15-25: reserve+release+rebind has the same TOCTOU window
	// as F-N-15-16 — retry the cycle on a fresh port when the bind
	// race is lost instead of failing the test.
	var s *SingBox
	var port int
	for attempt := 0; attempt < 8; attempt++ {
		reserved, err := net.Listen("tcp6", "[::]:0")
		if err != nil {
			t.Fatal(err)
		}
		port = reserved.Addr().(*net.TCPAddr).Port
		reserved.Close()
		spec.ServerPort = port
		s = New(config.KernelConfig{LogLevel: "warn", CustomConfig: custom, CustomRoute: routingTestAllow(first)})
		s.platform = batch5Platform{}
		if err := s.Start(&spec, users, kernel.TLSCert{}); err == nil {
			break
		} else {
			t.Logf("start attempt %d on reserved port %d failed: %v (retrying on a fresh port)", attempt, port, err)
			s.Stop()
			s = nil
		}
	}
	if s == nil {
		t.Fatal("sing-box did not start on any reserved port after 8 attempts")
	}
	defer s.Stop()

	connect := func(target *net.TCPListener) (net.Conn, error) {
		return connectAuthTestProxy("socks", fmt.Sprintf("127.0.0.1:%d", port), target.Addr().String(), users[0].UUID, users[0].UUID)
	}
	exchange := func(c net.Conn, want string) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, want); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
			t.Fatalf("echo got %q, want %q: %v", got, want, err)
		}
	}
	tally := tracker.New()
	sample := func(wantDelta, wantTotal int64) {
		t.Helper()
		// F-N-15-27: the 1s wall-clock deadline false-reds when
		// traffic settlement takes longer under load; settlement
		// is eventual, so poll for up to 15s.
		deadline := time.Now().Add(15 * time.Second)
		for {
			traffic, ips, count, err := s.GetUserTraffic(context.Background())
			want := [2]int64{wantTotal, wantTotal}
			if err != nil {
				t.Fatal(err)
			}
			// F-N-15-28: never index the map unchecked — a
			// missing user entry is a readable failure (or a
			// transient state worth another poll), not a panic.
			entry, ok := traffic[1]
			if ok && entry == want {
				tally.Process(traffic, ips, count)
				delta := tally.FlushTraffic()[1]
				if delta != [2]int64{wantDelta, wantDelta} {
					t.Fatalf("cumulative %v, delta %v, want delta %d each way", entry, delta, wantDelta)
				}
				t.Logf("cumulative upload/download %v, newly sampled %v", entry, delta)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("traffic got %v (user 1 present: %v), want %v", traffic, ok, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	old, err := connect(first)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	exchange(old, "before")
	sample(6, 6)
	replacement := spec
	// The routing change under test is a LOCAL route change: point
	// the local allow rule at the second echo target.
	s.cfg.CustomRoute = routingTestAllow(second)
	reloaded := make(chan error, 1)
	// F-N-15-26: give the during-swap exchange a real handshake.
	// Reload cannot pass s.mu until the test releases it, so the
	// exchange below is guaranteed to run while the reload is in
	// flight (invoked, not yet able to swap) — previously it raced
	// the reload and could silently run entirely before or after
	// the swap it was named for.
	s.mu.Lock()
	go func() { reloaded <- s.Reload(&replacement, users, kernel.TLSCert{}) }()
	exchange(old, "during-swap")
	s.mu.Unlock()
	if err := <-reloaded; err != nil {
		t.Fatal(err)
	}
	exchange(old, "during-drain")
	if rejected, err := connect(first); err == nil {
		_ = rejected.SetDeadline(time.Now().Add(time.Second))
		_, writeErr := io.WriteString(rejected, "retired")
		got := make([]byte, len("retired"))
		_, readErr := io.ReadFull(rejected, got)
		rejected.Close()
		if writeErr == nil && readErr == nil && string(got) == "retired" {
			t.Fatal("new connection received retired routing rules")
		}
	}
	current, err := connect(second)
	if err != nil {
		t.Fatalf("new rule did not permit forwarding: %v", err)
	}
	defer current.Close()
	exchange(current, "new")
	t.Log("old TCP connection drained and new connections used the replacement rules")
	sample(26, 32)

	old.Close()
	s.retiring.Wait()
	sample(0, 32)
	exchange(current, "after")
	sample(5, 37)
}

func routingTestAllow(listener *net.TCPListener) []map[string]any {
	return []map[string]any{{
		"ip_cidr":  []string{"127.0.0.1/32"},
		"port":     []int{listener.Addr().(*net.TCPAddr).Port},
		"outbound": "direct",
	}}
}

func routingTestEcho(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return listener
}
