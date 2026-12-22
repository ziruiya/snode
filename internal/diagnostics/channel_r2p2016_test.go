package diagnostics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// F-N-07-05 re-check: the finding claimed nil schedule tables panic,
// but every intOpenTable method is nil-receiver safe
// (bounded_containers.go). This test locks that ground truth in: a
// table-less queue (budget RESERVE failed) must degrade without any
// panic at the exact call sites the finding cited.
func TestR2P2016NilTablesDegradeWithoutPanic(t *testing.T) {
	q := &reportQueue{maxReports: maxQueueReports, maxBytes: maxQueueBytes}
	q.installAuxLocked() // q.pos.Len()/Range on a nil table are no-ops
	q.registerNodeLocked(7)
	if got := q.softLimit(); got != minQueueReports {
		t.Fatalf("softLimit with nil nodes = %d, want %d", got, minQueueReports)
	}
	if got := q.rank(7); got != 0 {
		t.Fatalf("rank with nil pos = %d, want 0", got)
	}
	// removeAt on a forensic item with a nil count table must not panic.
	q.items = append(q.items, queuedReport{forensic: &ForensicReport{NodeID: 7}})
	q.removeAt(0)
	if len(q.items) != 0 {
		t.Fatalf("removeAt left %d items", len(q.items))
	}
	// popForensicWithCharge on a table-less queue holding a forensic
	// item must also survive the nil count table.
	q.items = append(q.items, queuedReport{forensic: &ForensicReport{NodeID: 9}})
	if _, _, _, ok := q.popForensicWithCharge(); !ok {
		t.Fatal("popForensicWithCharge lost the queued shard")
	}
}

// F-N-07-11: releasing the control charge nils both channels under
// persistenceMu; concurrent readers/writers must not race (run with
// -race) and a dirty mark after release must fail, not send on a
// released channel.
func TestR2P2016ReleaseForensicControlChargeIsSynchronized(t *testing.T) {
	c := &Channel{
		forensicPersistSignal: make(chan forensicPersistRequest, 1),
		forensicWake:          make(chan struct{}, 1),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = c.forensicSignalChannel()
				_ = c.forensicWakeChannel()
				c.recordForensicDrop()
			}
		}()
	}
	c.releaseForensicControlCharge()
	wg.Wait()
	if c.forensicSignalChannel() != nil || c.forensicWakeChannel() != nil {
		t.Fatal("release left persistence channels reachable")
	}
	if err := c.dirtyMarkForensic(); err == nil {
		t.Fatal("dirty mark succeeded after control charge release")
	}
}

// F-N-07-20 / F-N-07-21: transient panel statuses must be retried by
// both send paths; permanent failures must not be retried; a valid
// QUEUED ack must still be accepted.
func TestR2P2016TransientIngestStatusesRetry(t *testing.T) {
	transient := []int{
		http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout,
	}
	for _, status := range transient {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"ack":true,"code":"QUEUED"}`))
		}))
		ch := &Channel{endpoint: server.URL, client: server.Client()}
		if retry, accepted := ch.send(context.Background(), Report{}); !retry || accepted {
			t.Fatalf("send status %d: retry=%v accepted=%v, want retry only", status, retry, accepted)
		}
		if retry, accepted := ch.sendForensic(context.Background(), ForensicReport{Type: "diag.forensic.v1"}); !retry || accepted {
			t.Fatalf("sendForensic status %d: retry=%v accepted=%v, want retry only", status, retry, accepted)
		}
		server.Close()
	}
	// Permanent rejection: no retry, no acceptance.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ack":false,"code":"BAD"}`))
	}))
	defer server.Close()
	ch := &Channel{endpoint: server.URL, client: server.Client()}
	if retry, accepted := ch.send(context.Background(), Report{}); retry || accepted {
		t.Fatalf("send 400: retry=%v accepted=%v, want neither", retry, accepted)
	}
	if retry, accepted := ch.sendForensic(context.Background(), ForensicReport{Type: "diag.forensic.v1"}); retry || accepted {
		t.Fatalf("sendForensic 400: retry=%v accepted=%v, want neither", retry, accepted)
	}
	// Valid acceptance still works.
	okServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", time.Now().UTC().Truncate(time.Second).Format(http.TimeFormat))
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ack":true,"code":"QUEUED"}`))
	}))
	defer okServer.Close()
	okCh := &Channel{endpoint: okServer.URL, client: okServer.Client()}
	if retry, accepted := okCh.send(context.Background(), Report{}); retry || !accepted {
		t.Fatalf("send 202 QUEUED: retry=%v accepted=%v, want accepted only", retry, accepted)
	}
	if retry, accepted := okCh.sendForensic(context.Background(), ForensicReport{Type: "diag.forensic.v1"}); retry || !accepted {
		t.Fatalf("sendForensic 202 QUEUED: retry=%v accepted=%v, want accepted only", retry, accepted)
	}
}

func TestR2P2016IsTransientIngestStatus(t *testing.T) {
	for _, status := range []int{200, 202, 400, 401, 403, 404, 422} {
		if isTransientIngestStatus(status) {
			t.Fatalf("status %d classified transient", status)
		}
	}
}
