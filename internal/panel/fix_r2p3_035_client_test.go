package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-24-04: a successful POST is counted exactly once.
func TestFix035PostSuccessCountedOnce(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()
	if err := client.PushStatus(1, [2]uint64{1, 1}, [2]uint64{1, 1}, [2]uint64{1, 1}); err != nil {
		t.Fatalf("PushStatus: %v", err)
	}
	if got := client.SnapshotMetrics().Success; got != 1 {
		t.Fatalf("success count = %d, want exactly 1", got)
	}
}

// F-N-24-06: non-string elements in a StringOrArray array input are an
// error, not a silent drop.
func TestFix035DecodeWeakRawRejectsNonStringElement(t *testing.T) {
	input := map[string]interface{}{
		"padding_scheme": []interface{}{"stop=8", float64(3)},
	}
	type TestConfig struct {
		PaddingScheme StringOrArray `json:"padding_scheme"`
	}
	var cfg TestConfig
	if err := decodeWeakRaw(input, &cfg); err == nil {
		t.Fatal("expected error for non-string element, got nil")
	}
}

// F-N-24-07: a nil *string in the stage variadic must not panic.
func TestFix035NilStagePointerDoesNotPanic(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/user") {
			if err := json.NewEncoder(w).Encode(UsersResponse{Users: []User{}}); err != nil {
				t.Errorf("encode: %v", err)
			}
			return
		}
		if err := json.NewEncoder(w).Encode(NodeConfig{Protocol: "vless", ServerPort: 443}); err != nil {
			t.Errorf("encode: %v", err)
		}
	})
	defer ts.Close()
	var nilStage *string
	cfg, err := client.GetConfig(nilStage)
	if err != nil || cfg == nil {
		t.Fatalf("GetConfig(nil stage): cfg=%v err=%v", cfg, err)
	}
	users, err := client.GetUsers(nilStage)
	if err != nil || users == nil {
		t.Fatalf("GetUsers(nil stage): users=%v err=%v", users, err)
	}
}

// F-N-24-08: structurally invalid configs are rejected at fetch time.
func TestFix035FetchConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		body string
		ok   bool
	}{
		{"valid", `{"protocol":"vless","server_port":443,"listen_ip":"0.0.0.0","tls":1}`, true},
		{"port zero", `{"protocol":"vless","server_port":0}`, false},
		{"port too large", `{"protocol":"vless","server_port":70000}`, false},
		{"port negative", `{"protocol":"vless","server_port":-1}`, false},
		{"bad listen ip", `{"protocol":"vless","server_port":443,"listen_ip":"999.1.1.1"}`, false},
		{"tls out of range", `{"protocol":"vless","server_port":443,"tls":5}`, false},
		{"missing protocol", `{"server_port":443}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(tc.body))
			})
			defer ts.Close()
			cfg, err := client.GetConfig()
			if tc.ok && (err != nil || cfg == nil) {
				t.Fatalf("valid config rejected: cfg=%v err=%v", cfg, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("invalid config accepted: %+v", cfg)
			}
		})
	}
}

type countingReadCloser struct {
	r io.Reader
	n int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
func (c *countingReadCloser) Close() error { return nil }

// F-N-24-09: drainAndClose drains large leftover bodies so the
// connection can be reused.
func TestFix035DrainAndCloseDrainsLargeBody(t *testing.T) {
	body := &countingReadCloser{r: strings.NewReader(strings.Repeat("x", 60_000))}
	drainAndClose(body)
	if body.n != 60_000 {
		t.Fatalf("drained %d bytes, want 60000 (above the old 512B cap, within the 64KB drain cap)", body.n)
	}
}

// F-N-24-10: an empty batch_id must not reach the panel.
func TestFix035ReportRejectsEmptyBatchID(t *testing.T) {
	called := 0
	var lastBody map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		called++
		if err := json.NewDecoder(r.Body).Decode(&lastBody); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()
	traffic := map[int][2]int64{1: {10, 20}}
	err := client.ReportContext(context.Background(), traffic, nil, nil, 0,
		[2]uint64{}, [2]uint64{}, [2]uint64{}, nil, &TrafficBatchMeta{BatchID: ""})
	if err == nil {
		t.Fatal("expected error for empty batch_id")
	}
	if called != 0 {
		t.Fatalf("server called %d times for rejected batch", called)
	}
	err = client.ReportContext(context.Background(), traffic, nil, nil, 0,
		[2]uint64{}, [2]uint64{}, [2]uint64{}, nil, &TrafficBatchMeta{BatchID: "b-1", CollectedFrom: 1, CollectedTo: 2})
	if err != nil {
		t.Fatalf("valid batch rejected: %v", err)
	}
	env, ok := lastBody["traffic_batch"].(map[string]interface{})
	if !ok || env["batch_id"] != "b-1" {
		t.Fatalf("traffic_batch envelope: %v", lastBody["traffic_batch"])
	}
}

// F-N-24-11: trailing garbage after the first JSON value is rejected
// at every decode point.
func TestFix035TrailingDataRejected(t *testing.T) {
	bodies := map[string]string{
		"/api/v2/server/handshake":       `{"websocket":{"enabled":false}} {"x":1}`,
		"/api/v1/server/UniProxy/config": `{"protocol":"vless","server_port":443} garbage`,
		"/api/v1/server/UniProxy/user":   `{"users":[]} {"x":1}`,
		"/api/v2/server/machine/nodes":   `{"nodes":[]} {"x":1}`,
	}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(bodies[r.URL.Path]))
	})
	defer ts.Close()
	if _, err := client.Handshake(); err == nil {
		t.Error("handshake: trailing data accepted")
	}
	if _, err := client.GetConfig(); err == nil {
		t.Error("config: trailing data accepted")
	}
	if _, err := client.GetUsers(); err == nil {
		t.Error("users: trailing data accepted")
	}
	if _, err := client.GetMachineNodes(); err == nil {
		t.Error("machine nodes: trailing data accepted")
	}
}

// F-N-24-12: PushAlive(nil) sends nothing; a non-nil empty map is a
// deliberate complete snapshot and is still sent (pinned semantics).
func TestFix035PushAliveEmptySendsNothing(t *testing.T) {
	calls := 0
	var lastBody map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if err := json.NewDecoder(r.Body).Decode(&lastBody); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()
	if err := client.PushAlive(nil); err != nil {
		t.Fatalf("PushAlive(nil): %v", err)
	}
	if calls != 0 {
		t.Fatal("server called for nil alive snapshot")
	}
	if err := client.PushAlive(map[int][]string{}); err != nil {
		t.Fatalf("PushAlive(empty): %v", err)
	}
	if calls != 1 || lastBody["alive_complete"] != true {
		t.Fatalf("empty complete snapshot not sent as-is: calls=%d body=%v", calls, lastBody)
	}
}

// F-N-24-17 coverage: Handshake, Report, GetMachineNodes,
// ReportMachineStatus, ForNode, machine-mode auth, withoutRequestURL.
func TestFix035HandshakeSuccess(t *testing.T) {
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/handshake" {
			t.Errorf("path: %s", r.URL.Path)
		}
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode auth body: %v", err)
		}
		if body["token"] != "test-token" || body["node_id"] != float64(1) {
			t.Errorf("auth body: %v", body)
		}
		w.Write([]byte(`{"websocket":{"enabled":true,"ws_url":"wss://panel.example:8076"},"settings":{"push_interval":30,"pull_interval":60}}`))
	})
	defer ts.Close()
	hs, err := client.Handshake()
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.WebSocket.Enabled || hs.WebSocket.WSURL != "wss://panel.example:8076" {
		t.Errorf("websocket: %+v", hs.WebSocket)
	}
	if hs.Settings.PushInterval != 30 || hs.Settings.PullInterval != 60 {
		t.Errorf("settings: %+v", hs.Settings)
	}
}

func TestFix035MachineModeAuthAndNodes(t *testing.T) {
	var nodeBody map[string]interface{}
	mc, closeFn := newTestServerMachine(t, &nodeBody)
	defer closeFn()
	out, err := mc.GetMachineNodes()
	if err != nil {
		t.Fatalf("GetMachineNodes: %v", err)
	}
	if len(out.Nodes) != 1 || out.Nodes[0].ID != 7 || out.Nodes[0].Type != "vless" {
		t.Fatalf("nodes: %+v", out.Nodes)
	}
	if nodeBody["machine_id"] != float64(42) || nodeBody["token"] != "test-token" {
		t.Errorf("machine auth body: %v", nodeBody)
	}
}

func newTestServerMachine(t *testing.T, nodeBody *map[string]interface{}) (*Client, func()) {
	t.Helper()
	ts, c := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(nodeBody); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.Write([]byte(`{"nodes":[{"id":7,"type":"vless","name":"n7"}],"base_config":{"push_interval":10,"pull_interval":20}}`))
	})
	client := NewClient(config.PanelConfig{URL: c.baseURL, Token: "test-token", MachineID: 42})
	return client, ts.Close
}

func TestFix035ReportMachineStatusAndForNode(t *testing.T) {
	var gotPath string
	var gotBody map[string]interface{}
	ts, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})
	defer ts.Close()
	if err := client.ReportMachineStatus(12.5, [2]uint64{100, 40}, [2]uint64{0, 0}, [2]uint64{9, 3}, 100, 200); err != nil {
		t.Fatalf("ReportMachineStatus: %v", err)
	}
	if gotPath != "/api/v2/server/machine/status" {
		t.Errorf("path: %s", gotPath)
	}
	net, ok := gotBody["net"].(map[string]interface{})
	if !ok || net["in_speed"] != float64(100) || net["out_speed"] != float64(200) {
		t.Errorf("net: %v", gotBody["net"])
	}
	node := client.ForNode(7)
	if node.nodeID != 7 || node.machineID != client.machineID || node.baseURL != client.baseURL {
		t.Errorf("ForNode binding: nodeID=%d machineID=%d", node.nodeID, node.machineID)
	}
}

func TestFix035MachineModeQueryAuth(t *testing.T) {
	var query url.Values
	ts, base := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		if err := json.NewEncoder(w).Encode(NodeConfig{Protocol: "vless", ServerPort: 443}); err != nil {
			t.Errorf("encode: %v", err)
		}
	})
	defer ts.Close()
	mc := NewClient(config.PanelConfig{URL: base.baseURL, Token: "test-token", MachineID: 42, NodeID: 7})
	if _, err := mc.GetConfig(); err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if query.Get("machine_id") != "42" || query.Get("node_id") != "7" {
		t.Errorf("machine query auth: %v", query)
	}
}

func TestFix035WithoutRequestURLRedacts(t *testing.T) {
	in := &url.Error{Op: "Get", URL: "https://panel.example/config?token=SECRET", Err: errors.New("boom")}
	out := withoutRequestURL(in)
	if strings.Contains(out.Error(), "SECRET") {
		t.Fatalf("token leaked in error: %v", out)
	}
	if !strings.Contains(out.Error(), "[redacted]") {
		t.Fatalf("redaction marker missing: %v", out)
	}
	plain := errors.New("plain")
	if withoutRequestURL(plain) != plain {
		t.Fatal("non-URL error must pass through unchanged")
	}
}
