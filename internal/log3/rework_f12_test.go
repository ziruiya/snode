package log3

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// F-N-20-12 rework: DisabledRing StorePinPayload must return a copy of
// the input payload (not (nil, nil)), so the sole production caller in
// freeze.go keeps a non-empty upload body in the disabled-ring fallback.
func TestStorePinPayloadDisabledRingReturnsCopyOfPayload(t *testing.T) {
	r := DisabledRing()
	start := HourStart(time.Now())
	payload := []byte("payload-abc")
	snapshot := append([]byte(nil), payload...)
	got, err := r.StorePinPayload("cmd-disabled", start, start.Add(time.Hour), payload)
	if err != nil {
		t.Fatalf("StorePinPayload disabled err=%v, want nil", err)
	}
	if !bytes.Equal(got, snapshot) {
		t.Fatalf("StorePinPayload disabled got %q, want byte-equal to input %q", got, snapshot)
	}
	if len(got) == 0 {
		t.Fatal("StorePinPayload disabled returned empty payload")
	}
	got[0] = 0x58
	if !bytes.Equal(payload, snapshot) {
		t.Fatalf("mutating returned slice changed input: got input %q, want %q", payload, snapshot)
	}
}

// F-N-20-12 rework: the freeze upload path (freeze.go process ->
// StorePinPayload -> doRaw POST /slices) must send a non-empty body
// when the ring is a DisabledRing. The disabled ring is given an empty
// temp dir so ReadSlice can run (DisabledRing itself has no dir);
// Pin/PinSlice/Unpin/StorePinPayload all take their disabled guards.
func TestFreezeUploadWithDisabledRingSendsNonEmptyPayload(t *testing.T) {
	r := DisabledRing()
	r.dir = t.TempDir()
	h := HourStart(time.Now())
	bodyCh := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/api/v2/diagnostics/dest/commands":
			_ = json.NewEncoder(w).Encode(FreezePoll{Commands: []FreezeCommand{{
				CommandID: 77, UserIDs: []int{2}, WindowStartUTC: h.Format(time.RFC3339), WindowEndUTC: h.Add(time.Hour).Format(time.RFC3339),
			}}})
		case "/api/v2/diagnostics/dest/slices":
			body, _ := io.ReadAll(rq.Body)
			select {
			case bodyCh <- body:
			default:
			}
			_ = json.NewEncoder(w).Encode(SliceReply{SliceID: 77, HashOK: true})
		default:
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		}
	}))
	defer server.Close()
	c := NewFreezeClient(server.URL, "token", 1, 1, 1, r)
	c.SetHTTPClient(server.Client())
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	var body []byte
	select {
	case body = <-bodyCh:
	default:
		t.Fatal("freeze made no slice upload")
	}
	if len(body) == 0 {
		t.Fatal("freeze upload body is empty with DisabledRing")
	}
	var decoded freezeSlicePayload
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("freeze upload body is not the slice payload JSON: %v (body=%q)", err, body)
	}
	if decoded.CommandID != 77 {
		t.Fatalf("freeze upload command_id=%d, want 77", decoded.CommandID)
	}
}
