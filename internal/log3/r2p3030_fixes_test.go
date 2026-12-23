package log3

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// F-N-19-02: prune must drop keys that can never parse as an hour,
// not only old parseable ones.
func TestR2P3030PruneDropsUnparseableKeys(t *testing.T) {
	st := &browseState{Exported: map[string]string{}, Disputed: map[string]string{}}
	recent := time.Now().Add(-time.Hour).Unix()
	st.Exported["not-a-number"] = "fp-bad"
	st.Exported["1000"] = "fp-old"
	st.Exported[strconv.FormatInt(recent, 10)] = "fp-new"
	st.Disputed["also|bad"] = "fp-bad"
	st.Disputed[strconv.FormatInt(recent, 10)] = "fp-new"
	st.prune(time.Now())
	if _, ok := st.Exported["not-a-number"]; ok {
		t.Fatal("unparseable Exported key survived prune")
	}
	if _, ok := st.Disputed["also|bad"]; ok {
		t.Fatal("unparseable Disputed key survived prune")
	}
	if _, ok := st.Exported["1000"]; ok {
		t.Fatal("stale Exported key survived prune")
	}
	if st.Exported[strconv.FormatInt(recent, 10)] != "fp-new" || st.Disputed[strconv.FormatInt(recent, 10)] != "fp-new" {
		t.Fatal("recent entries must survive prune")
	}
}

// F-N-19-04: two different row sets whose plain "u|d|k|f|l|n"
// concatenations collide must fingerprint differently once Dest is
// escaped; the shared panel fixture (ordinary dests) is unchanged
// and is asserted by TestBrowseFingerprintSharedFixture.
func TestR2P3030FingerprintEscapesDestDelimiters(t *testing.T) {
	twoRows := []LiteRow{
		{UserID: 1, Dest: "x", Kind: 0, First: 0, Last: 0, Hits: 0},
		{UserID: 2, Dest: "y", Kind: 0, First: 0, Last: 0, Hits: 0},
	}
	oneRow := []LiteRow{
		{UserID: 1, Dest: "x|0|0|0|0\n2|y", Kind: 0, First: 0, Last: 0, Hits: 0},
	}
	if BrowseFingerprint(twoRows) == BrowseFingerprint(oneRow) {
		t.Fatal("fingerprint collision: delimiter-bearing Dest must be escaped")
	}
	pipe := []LiteRow{{UserID: 1, Dest: "a|b", Kind: 0}}
	plain := []LiteRow{{UserID: 1, Dest: "a", Kind: 0}}
	// Sanity: distinct ordinary sets still differ.
	if BrowseFingerprint(pipe) == BrowseFingerprint(plain) {
		t.Fatal("distinct dests must not collide")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// F-N-19-05: a non-loopback http base URL must be refused before
// any request is attempted (the payload carries the machine token).
func TestR2P3030BrowsePostRejectsPlainHTTP(t *testing.T) {
	var calls atomic.Int32
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, http.ErrServerClosed
	})
	c := NewBrowseClient("http://panel.example", "token", 1, 1)
	c.SetHTTPClient(&http.Client{Transport: transport})
	if _, _, err := c.post(context.Background(), browseBatchPayload{}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("post over plain http = err %v, want https refusal", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("transport invoked %d times, want 0 (refusal must precede the request)", calls.Load())
	}
	if err := validateBrowseBaseURL("https://panel.example"); err != nil {
		t.Fatalf("https base URL refused: %v", err)
	}
	if err := validateBrowseBaseURL("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("loopback http base URL refused: %v", err)
	}
}

// F-N-19-06: a repair-unavailable report answered with anything
// other than the panel's "repair_noted" status (here a dispute,
// for which post returns a nil error) must surface as an error.
func TestR2P3030RepairUnavailableUnexpectedAckFails(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	a := NewAggregator(r, 1, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var payload browseBatchPayload
		_ = json.NewDecoder(req.Body).Decode(&payload)
		w.Header().Set("Content-Type", "application/json")
		if len(payload.RepairUnavailable) > 0 {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(browseAck{Status: "dispute"})
			return
		}
		_ = json.NewEncoder(w).Encode(browseAck{Status: "applied"})
	}))
	defer server.Close()
	e := NewBrowseExporter(server.URL, "token", 3, 1, r, a, true)
	gone := HourStart(time.Now()).Add(-100 * time.Hour).Unix()
	e.noteAck(browseAck{PendingRepairs: []int64{gone}})
	if err := e.handleRepairs(context.Background()); err == nil || !strings.Contains(err.Error(), "repair-unavailable") {
		t.Fatalf("handleRepairs with dispute ack = err %v, want repair-unavailable error", err)
	}
}

// F-N-19-11/-12/-13: FreezeClient coverage for the existing-slice
// success branch, the retry-then-success path, and ack detail
// sanitisation on a pin failure.
func freezeTestServer(t *testing.T, sliceHandler func(attempt int) SliceReply, ackCapture *map[string]interface{}) *httptest.Server {
	t.Helper()
	h := HourStart(time.Now())
	var attempts atomic.Int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch {
		case rq.URL.Path == "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 31, UserIDs: []int{5}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339)}}})
		case rq.URL.Path == "/api/v2/diagnostics/dest/slices":
			_ = json.NewEncoder(w).Encode(sliceHandler(int(attempts.Add(1))))
		default:
			var payload map[string]interface{}
			_ = json.NewDecoder(rq.Body).Decode(&payload)
			*ackCapture = payload
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
}

func TestR2P3030FreezeExistingSliceAckUploads(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	var ack map[string]interface{}
	server := freezeTestServer(t, func(int) SliceReply {
		return SliceReply{SliceID: 9, HashOK: true, ExistingSlice: true}
	}, &ack)
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ack["status"] != "uploaded" || ack["slice_id"] != float64(9) {
		t.Fatalf("ack = %v, want uploaded slice_id 9", ack)
	}
}

func TestR2P3030FreezeRetryThenSuccess(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	var ack map[string]interface{}
	server := freezeTestServer(t, func(attempt int) SliceReply {
		if attempt == 1 {
			return SliceReply{HashOK: false}
		}
		return SliceReply{SliceID: 3, HashOK: true}
	}, &ack)
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ack["status"] != "uploaded" || ack["slice_id"] != float64(3) {
		t.Fatalf("ack = %v, want uploaded slice_id 3 after one retry", ack)
	}
}

func TestR2P3030FreezePinFailureDetailIsGeneric(t *testing.T) {
	r, err := NewRing(t.TempDir(), 1, "token")
	if err != nil {
		t.Fatal(err)
	}
	old := HourStart(time.Now()).Add(-1000 * time.Hour)
	var ack map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{CommandID: 32, UserIDs: []int{5}, WindowStartUTC: old.Format(time.RFC3339), WindowEndUTC: old.Add(time.Hour).Format(time.RFC3339)}}})
		default:
			_ = json.NewDecoder(rq.Body).Decode(&ack)
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	_ = c.PollOnce(context.Background())
	detail, _ := ack["detail"].(string)
	if ack["status"] != "failed" || detail != "pin freeze slice failed" {
		t.Fatalf("ack = %v, want failed with generic pin detail", ack)
	}
	if strings.Contains(detail, "retention") {
		t.Fatalf("ack detail leaks internal error text: %q", detail)
	}
}
