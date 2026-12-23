package health

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

// F-N-12-08: post must drain the response body before Close, or the
// transport cannot reuse the connection (MaxIdleConns=1) and every
// cycle rebuilds it. The server counts distinct connections across two
// posts that return a non-trivial body: drained -> 1, undrained -> 2.
func TestR2P3023PostDrainsBodyAndReusesConnection(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 4096))
	}))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		conns.Add(1)
		return ctx
	}
	srv.Start()
	defer srv.Close()
	ch := &Channel{
		endpoint: srv.URL, token: "tok", machine: 1,
		client:   &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConns: 1}},
		interval: time.Second,
	}
	col := NewCollector(&fakeSource{}, 1)
	ch.post(context.Background(), col)
	ch.post(context.Background(), col)
	if got := conns.Load(); got != 1 {
		t.Fatalf("connections used for 2 posts = %d, want 1 (response body not drained before Close)", got)
	}
}

// F-N-12-07: a request-construction failure must be logged, not silently
// dropped (the channel header promises send errors are logged). An
// endpoint containing a control character makes
// http.NewRequestWithContext fail deterministically.
func TestR2P3023PostLogsRequestError(t *testing.T) {
	var buf bytes.Buffer
	nlog.Init(&buf, slog.LevelDebug, false)
	ch := &Channel{
		endpoint: "http://panel\x7f.invalid/health", token: "tok", machine: 1,
		client:   &http.Client{Timeout: time.Second},
		interval: time.Second,
	}
	col := NewCollector(&fakeSource{}, 1)
	ch.post(context.Background(), col)
	if !strings.Contains(buf.String(), "health post request failed") {
		t.Fatalf("request-construction failure was not logged; log = %q", buf.String())
	}
}

// F-N-12-20: diskUseRatio counts the root reserve as free (Bfree
// semantics). blocks=100, bfree=30 (of which 5 are reserve, so
// Bavail=25) must give 0.70, not the Bavail-based 0.75.
func TestR2P3023DiskUseRatioExcludesReserve(t *testing.T) {
	got := diskUseRatio(100, 30)
	if got == nil || *got != 0.70 {
		t.Fatalf("diskUseRatio(100,30) = %v, want 0.70", got)
	}
	if diskUseRatio(0, 0) != nil {
		t.Fatalf("diskUseRatio(0,0) must be nil")
	}
}
