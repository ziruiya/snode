package log3

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
)

// F-N-19-01: a ring row whose WindowStartUTC does not parse must not
// vanish silently from the export grouping — the skip has to leave a
// log trace carrying the row's window string and user id, while
// well-formed rows keep grouping exactly as before.
func TestGroupBrowseRowsByHourLogsUnparseableWindowRow(t *testing.T) {
	var logs bytes.Buffer
	nlog.Init(&logs, slog.LevelDebug, false)
	t.Cleanup(func() { nlog.Init(nil, slog.LevelInfo, true) })

	hour := HourStart(time.Now()).Add(-3 * time.Hour)
	sealed := hour.Add(2 * time.Hour)
	good := Row{WindowStartUTC: hour.Format(time.RFC3339), UserID: 42, DestDomain: "example.com", Sessions: 2}
	bad := Row{WindowStartUTC: "not-a-timestamp", UserID: 77, DestDomain: "lost.example", Sessions: 5}
	unsealed := Row{WindowStartUTC: sealed.Format(time.RFC3339), UserID: 9, DestDomain: "late.example", Sessions: 1}

	byHour := groupBrowseRowsByHour([]Row{good, bad, unsealed}, sealed)

	if got := byHour[hour.Unix()]; len(got) != 1 || got[0].UserID != 42 {
		t.Fatalf("sealed hour rows = %v, want exactly the well-formed row", got)
	}
	for h, rows := range byHour {
		for _, r := range rows {
			if r.UserID == 77 {
				t.Fatalf("unparseable row was grouped into hour %d: %+v", h, r)
			}
			if r.UserID == 9 {
				t.Fatalf("unsealed row was grouped into hour %d: %+v", h, r)
			}
		}
	}
	out := logs.String()
	if !strings.Contains(out, "unparseable window start") {
		t.Fatalf("skip of the unparseable row left no log trace; logs = %q", out)
	}
	if !strings.Contains(out, "not-a-timestamp") || !strings.Contains(out, "77") {
		t.Fatalf("skip log does not identify the dropped row; logs = %q", out)
	}
}

// F-N-19-10: the machine token must not appear in any FreezeClient
// request URL; it travels in the X-Machine-Token header instead. The
// non-secret routing identifiers stay in the query.
func TestFreezeClientTokenNotInURLSentAsHeader(t *testing.T) {
	const secret = "machine-secret-token-r2p2028"
	type seen struct {
		url      string
		query    string
		tokenHdr string
		auth     string
	}
	var requests []seen
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		requests = append(requests, seen{url: rq.URL.String(), query: rq.URL.RawQuery, tokenHdr: rq.Header.Get("X-Machine-Token"), auth: rq.Header.Get("Authorization")})
		_ = json.NewEncoder(w).Encode(FreezePoll{})
	}))
	defer server.Close()

	c := NewFreezeClient(server.URL, secret, 7, 3, 1, DisabledRing())
	c.SetHTTPClient(server.Client())

	if u := c.authURL("/api/v2/diagnostics/dest/commands"); strings.Contains(u, secret) || strings.Contains(u, "token=") {
		t.Fatalf("authURL still carries the token: %s", u)
	}
	if err := c.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 1 {
		t.Fatalf("poll issued %d requests, want 1", len(requests))
	}
	got := requests[0]
	if strings.Contains(got.url, secret) {
		t.Fatalf("token leaked into request URL: %s", got.url)
	}
	if got.tokenHdr != secret {
		t.Fatalf("X-Machine-Token header = %q, want the machine token", got.tokenHdr)
	}
	if got.auth != "" {
		t.Fatalf("Authorization header = %q, want empty (panel only accepts X-Machine-Token)", got.auth)
	}
	if !strings.Contains(got.query, "machine_id=7") || !strings.Contains(got.query, "node_id=3") {
		t.Fatalf("routing identifiers missing from query: %q", got.query)
	}
}
