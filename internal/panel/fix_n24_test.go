package panel

// R2-P2-033 (N-24) discriminating tests for F-N-24-01/02/03/05/18/19/20/
// 32/33/34/35/36/40. Each test fails on the pre-fix code and passes after.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-24-01: GET auth token must travel in the X-Machine-Token header,
// never in the URL query.
func TestN24TokenInHeaderNotQuery(t *testing.T) {
	var gotHeader, gotQueryToken string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Machine-Token")
		gotQueryToken = r.URL.Query().Get("token")
		_ = json.NewEncoder(w).Encode(NodeConfig{Protocol: "vless", ServerPort: 443})
	}))
	defer ts.Close()
	client := NewClient(config.PanelConfig{URL: ts.URL, Token: "secret-token", NodeID: 7})
	if _, err := client.GetConfig(); err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	if gotHeader != "secret-token" {
		t.Fatalf("X-Machine-Token header = %q, want the token", gotHeader)
	}
	if gotQueryToken != "" {
		t.Fatalf("token leaked into URL query: %q", gotQueryToken)
	}
}

// F-N-24-02: a remote plain-http panel URL must be refused; loopback
// http (httptest) stays allowed per TestN24TokenInHeaderNotQuery.
func TestN24RemoteHTTPPanelRejected(t *testing.T) {
	client := NewClient(config.PanelConfig{URL: "http://203.0.113.10:8080", Token: "t", NodeID: 1})
	_, err := client.GetConfig()
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("remote http panel: err = %v, want an https refusal", err)
	}
	bad := NewClient(config.PanelConfig{URL: "ftp://panel.example.com", Token: "t", NodeID: 1})
	if _, err := bad.GetConfig(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("non-http(s) scheme: err = %v, want an https refusal", err)
	}
	good := NewClient(config.PanelConfig{URL: "https://panel.example.com", Token: "t", NodeID: 1})
	if _, err := good.GetConfig(); err != nil && strings.Contains(err.Error(), "must use https") {
		t.Fatalf("https panel wrongly refused at scheme validation: %v", err)
	}
}

// F-N-24-03: oversized panel responses must be refused, not decoded
// into memory without bound.
func TestN24OversizedResponseRejected(t *testing.T) {
	big := strings.Repeat(" ", (10<<20)+1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer ts.Close()
	client := NewClient(config.PanelConfig{URL: ts.URL, Token: "t", NodeID: 1})
	if _, err := client.GetConfig(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized config response: err = %v, want size refusal", err)
	}
	if _, err := client.Handshake(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized handshake response: err = %v, want size refusal", err)
	}
	if _, err := client.GetUsers(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized users response: err = %v, want size refusal", err)
	}
	if _, err := client.GetMachineNodes(); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized machine nodes response: err = %v, want size refusal", err)
	}
}

// F-N-24-05: decodeWeakRaw must return an error, never panic, when the
// mapstructure decoder cannot be constructed for the output value.
func TestN24DecodeWeakRawBadOutput(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("decodeWeakRaw panicked: %v", r)
		}
	}()
	if err := decodeWeakRaw(map[string]interface{}{"a": 1}, 42); err == nil {
		t.Fatal("decodeWeakRaw with a non-pointer output must return an error")
	}
	if err := decodeWeakRaw(map[string]interface{}{"a": 1}, nil); err == nil {
		t.Fatal("decodeWeakRaw with a nil output must return an error")
	}
}

func n24RelayServer(t *testing.T, doc string) (*httptest.Server, *Client) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(doc))
	}))
	client := NewClient(config.PanelConfig{URL: ts.URL, Token: "tok", MachineID: 99})
	return ts, client
}

const n24GoodRule = `{"rule_code":"RL1","transport":"tcp","listen_ip":"127.0.0.1","listen_port":18080,"target_type":"MANUAL","target_host":"127.0.0.1","target_port":9000}`

func n24RelayDoc(rules string, mutate func(map[string]interface{})) string {
	env := map[string]interface{}{
		"protocol":   "relay.config.v1",
		"machine_id": 99,
		"version":    3,
		"hash":       "hash-3",
		"config": map[string]interface{}{
			"protocol": "relay.config.v1", "machine_id": 99, "version": 3,
			"relay_enabled": true, "machine_status": "ENABLED",
			"rules": json.RawMessage("[" + rules + "]"),
		},
	}
	if mutate != nil {
		mutate(env)
	}
	raw, _ := json.Marshal(env)
	return string(raw)
}

// F-N-24-18: relay config consistency validation.
func TestN24RelayConfigConsistency(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]interface{})
	}{
		{"envelope machine mismatch", func(e map[string]interface{}) { e["machine_id"] = 100 }},
		{"document machine mismatch", func(e map[string]interface{}) {
			e["config"].(map[string]interface{})["machine_id"] = 100
		}},
		{"version mismatch", func(e map[string]interface{}) {
			e["config"].(map[string]interface{})["version"] = 4
		}},
		{"protocol mismatch", func(e map[string]interface{}) { e["protocol"] = "relay.config.v2" }},
		{"missing hash", func(e map[string]interface{}) { delete(e, "hash") }},
		{"empty hash", func(e map[string]interface{}) { e["hash"] = " " }},
	}
	for _, tc := range cases {
		ts, client := n24RelayServer(t, n24RelayDoc(n24GoodRule, tc.mutate))
		_, err := client.FetchRelayConfigContext(context.Background())
		ts.Close()
		if err == nil {
			t.Fatalf("%s: inconsistent relay config accepted", tc.name)
		}
	}
	// The consistent document passes, and "nothing published" passes.
	ts, client := n24RelayServer(t, n24RelayDoc(n24GoodRule, nil))
	defer ts.Close()
	out, err := client.FetchRelayConfigContext(context.Background())
	if err != nil || out == nil || out.Config == nil || len(out.Config.Rules) != 1 {
		t.Fatalf("good relay config: out=%v err=%v", out, err)
	}
	ts2, client2 := n24RelayServer(t, `{"protocol":"relay.config.v1","machine_id":99,"version":0}`)
	defer ts2.Close()
	if _, err := client2.FetchRelayConfigContext(context.Background()); err != nil {
		t.Fatalf("unpublished relay config must be accepted: %v", err)
	}
}

// F-N-24-19: relay rule field validation.
func TestN24RelayRuleValidation(t *testing.T) {
	bad := []string{
		`{"rule_code":"","listen_port":18080,"target_port":9000,"target_type":"MANUAL","target_host":"127.0.0.1"}`,
		`{"rule_code":"RL1","listen_port":0,"target_port":9000,"target_type":"MANUAL","target_host":"127.0.0.1"}`,
		`{"rule_code":"RL1","listen_port":70000,"target_port":9000,"target_type":"MANUAL","target_host":"127.0.0.1"}`,
		`{"rule_code":"RL1","listen_port":18080,"target_port":-1,"target_type":"MANUAL","target_host":"127.0.0.1"}`,
		`{"rule_code":"RL1","listen_port":18080,"target_port":9000,"target_type":"MANUAL","target_host":""}`,
		`{"rule_code":"RL1","listen_port":18080,"target_port":9000,"target_type":"MANUAL","target_host":"127.0.0.1","allowlist_cidrs":["10.0.0.0/33"]}`,
		`{"rule_code":"RL1","listen_port":18080,"target_port":9000,"target_type":"MANUAL","target_host":"127.0.0.1","listen_ip":"not-an-ip"}`,
	}
	for i, rule := range bad {
		ts, client := n24RelayServer(t, n24RelayDoc(rule, nil))
		_, err := client.FetchRelayConfigContext(context.Background())
		ts.Close()
		if err == nil {
			t.Fatalf("bad rule %d accepted: %s", i, rule)
		}
	}
	// Duplicate rule_code in one document.
	ts, client := n24RelayServer(t, n24RelayDoc(n24GoodRule+","+n24GoodRule, nil))
	defer ts.Close()
	if _, err := client.FetchRelayConfigContext(context.Background()); err == nil {
		t.Fatal("duplicate rule_code accepted")
	}
}

// F-N-24-20: a 200 envelope with status=error must surface as an error,
// not as zero counters booked successfully.
func TestN24RelayTrafficEnvelopeStatus(t *testing.T) {
	mk := func(body string) (*httptest.Server, *Client) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		return ts, NewClient(config.PanelConfig{URL: ts.URL, Token: "tok", MachineID: 99})
	}
	batches := []RelayTrafficBatch{{RuleCode: "RL1", BootID: "b1", Seq: 1}}

	ts, client := mk(`{"status":"error","data":{"accepted":0}}`)
	defer ts.Close()
	if _, err := client.PostRelayTrafficContext(context.Background(), batches); err == nil {
		t.Fatal("status=error envelope returned as success")
	}
	ts2, client2 := mk(`{"status":"success","data":{"accepted":1,"duplicates":2}}`)
	defer ts2.Close()
	res, err := client2.PostRelayTrafficContext(context.Background(), batches)
	if err != nil || res.Accepted != 1 || res.Duplicates != 2 {
		t.Fatalf("status=success envelope: res=%v err=%v", res, err)
	}
	ts3, client3 := mk(`{"accepted":5}`)
	defer ts3.Close()
	res, err = client3.PostRelayTrafficContext(context.Background(), batches)
	if err != nil || res.Accepted != 5 {
		t.Fatalf("bare result: res=%v err=%v", res, err)
	}
}

// F-N-24-32: WS token must travel in the X-Machine-Token dial header,
// never in the dial URL query.
func TestN24WSTokenInHeaderNotQuery(t *testing.T) {
	var gotHeader, gotQueryToken string
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Machine-Token")
		gotQueryToken = r.URL.Query().Get("token")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(wsMessage{Event: "auth.success", Data: json.RawMessage(`{"node_id":1}`)})
		time.Sleep(100 * time.Millisecond)
	}))
	defer ts.Close()
	client := NewWSClient("ws"+strings.TrimPrefix(ts.URL, "http"), "ws-secret", 1, WSClientConfig{}, func(WSEvent) {}, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { _ = client.connect(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connect did not return")
	}
	if gotHeader != "ws-secret" {
		t.Fatalf("X-Machine-Token dial header = %q, want the token", gotHeader)
	}
	if gotQueryToken != "" {
		t.Fatalf("token leaked into WS dial URL query: %q", gotQueryToken)
	}
}

// F-N-24-33: a remote plain-ws panel URL must be refused.
func TestN24RemoteWSRejected(t *testing.T) {
	client := NewWSClient("ws://203.0.113.10:8076", "t", 1, WSClientConfig{}, func(WSEvent) {}, nil, nil)
	err := client.connect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "wss") {
		t.Fatalf("remote ws: err = %v, want a wss refusal", err)
	}
}

// F-N-24-34: a data event with no onEvent registered must not panic.
func TestN24NilOnEventNoPanic(t *testing.T) {
	client := NewWSClient("ws://127.0.0.1:1", "t", 1, WSClientConfig{}, nil, nil, nil)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("handleMessage with nil onEvent panicked: %v", r)
		}
	}()
	data, _ := json.Marshal(syncConfigPayload{Config: NodeConfig{Protocol: "vless", ServerPort: 443}})
	client.handleMessage(wsMessage{Event: WSEventSyncConfig, Data: data})
}

// F-N-24-35: unknown delta actions must be dropped; add/remove pass.
func TestN24DeltaActionValidation(t *testing.T) {
	var got []WSEvent
	client := NewWSClient("ws://127.0.0.1:1", "t", 1, WSClientConfig{}, func(e WSEvent) { got = append(got, e) }, nil, nil)
	mk := func(action string) wsMessage {
		data, _ := json.Marshal(syncUserDeltaPayload{Action: action, Users: []User{{ID: 1, UUID: "u"}}})
		return wsMessage{Event: WSEventSyncUserDelta, Data: data}
	}
	client.handleMessage(mk("removed"))
	client.handleMessage(mk(""))
	if len(got) != 0 {
		t.Fatalf("unknown/empty delta actions delivered: %v", got)
	}
	client.handleMessage(mk("remove"))
	if len(got) != 1 || got[0].DeltaAction != "remove" {
		t.Fatalf("valid delta action not delivered: %v", got)
	}
}

// F-N-24-36: sync.devices must distinguish a missing users field
// (malformed, drop) from an explicit empty map (valid snapshot).
func TestN24DevicesUsersPresence(t *testing.T) {
	var got []WSEvent
	client := NewWSClient("ws://127.0.0.1:1", "t", 1, WSClientConfig{}, func(e WSEvent) { got = append(got, e) }, nil, nil)
	client.handleMessage(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(`{"node_id":1}`)})
	client.handleMessage(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(`{"users":null}`)})
	if len(got) != 0 {
		t.Fatalf("devices events with missing/null users delivered: %v", got)
	}
	client.handleMessage(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(`{"users":{}}`)})
	if len(got) != 1 || got[0].DeviceUsers == nil || len(got[0].DeviceUsers) != 0 {
		t.Fatalf("explicit empty devices snapshot not delivered as non-nil empty map: %v", got)
	}
	client.handleMessage(wsMessage{Event: WSEventSyncDevices, Data: json.RawMessage(`{"users":{"7":["10.0.0.1"]}}`)})
	if len(got) != 2 || len(got[1].DeviceUsers[7]) != 1 {
		t.Fatalf("populated devices snapshot not delivered: %v", got)
	}
}
