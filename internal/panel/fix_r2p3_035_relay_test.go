package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ziruiya/xboard-node/internal/config"
)

func relayTestClient(t *testing.T, handler http.HandlerFunc) (*Client, func()) {
	t.Helper()
	ts, base := newTestServer(handler)
	mc := NewClient(config.PanelConfig{URL: base.baseURL, Token: "test-token", MachineID: 9})
	return mc, ts.Close
}

// F-N-24-25/26: relay request shape (path, auth, batches) and the
// success paths for config, ack and traffic (envelope and bare,
// rejected_batches parsing).
func TestFix035RelayRequestShapeAndSuccessPaths(t *testing.T) {
	var paths []string
	var bodies []map[string]interface{}
	mc, closeFn := relayTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		bodies = append(bodies, body)
		switch r.URL.Path {
		case "/api/v2/server/machine/relay/config":
			w.Write([]byte(`{"protocol":"relay.config.v1","machine_id":9,"version":3,"hash":"abc","config":null}`))
		case "/api/v2/server/machine/relay/ack":
			w.WriteHeader(http.StatusOK)
		case "/api/v2/server/machine/relay/traffic":
			w.Write([]byte(`{"status":"success","data":{"accepted":2,"duplicates":1,"rejected":1,"rejected_batches":[{"rule_code":"r1","boot_id":"b1","seq":4,"reason":"unknown_rule"}]}}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	defer closeFn()

	cfg, err := mc.FetchRelayConfigContext(context.Background())
	if err != nil {
		t.Fatalf("FetchRelayConfig: %v", err)
	}
	if cfg.Version != 3 || cfg.Hash == nil || *cfg.Hash != "abc" || cfg.Config != nil {
		t.Fatalf("config: %+v", cfg)
	}
	if err := mc.PostRelayAckContext(context.Background(), 3, "abc", true, ""); err != nil {
		t.Fatalf("PostRelayAck: %v", err)
	}
	res, err := mc.PostRelayTrafficContext(context.Background(), []RelayTrafficBatch{
		{RuleCode: "r1", BootID: "b1", Seq: 4, BytesIn: 10},
		{RuleCode: "r1", BootID: "b1", Seq: 5, BytesIn: 20},
	})
	if err != nil {
		t.Fatalf("PostRelayTraffic: %v", err)
	}
	if res.Accepted != 2 || res.Duplicates != 1 || res.Rejected != 1 ||
		len(res.RejectedBatches) != 1 || res.RejectedBatches[0].Reason != "unknown_rule" {
		t.Fatalf("traffic result: %+v", res)
	}
	wantPaths := []string{
		"/api/v2/server/machine/relay/config",
		"/api/v2/server/machine/relay/ack",
		"/api/v2/server/machine/relay/traffic",
	}
	if len(paths) != 3 {
		t.Fatalf("paths: %v", paths)
	}
	for i, wp := range wantPaths {
		if paths[i] != wp {
			t.Errorf("call %d path = %s, want %s", i, paths[i], wp)
		}
		if bodies[i]["token"] != "test-token" || bodies[i]["machine_id"] != float64(9) {
			t.Errorf("call %d auth fields: %v", i, bodies[i])
		}
	}
	if bodies[1]["version"] != float64(3) || bodies[1]["applied"] != true || bodies[1]["hash"] != "abc" {
		t.Errorf("ack body: %v", bodies[1])
	}
	batches, ok := bodies[2]["batches"].([]interface{})
	if !ok || len(batches) != 2 {
		t.Fatalf("traffic batches body: %v", bodies[2]["batches"])
	}
	first, _ := batches[0].(map[string]interface{})
	if first["rule_code"] != "r1" || first["boot_id"] != "b1" || first["seq"] != float64(4) {
		t.Errorf("first batch: %v", first)
	}
}

func TestFix035RelayTrafficBareResult(t *testing.T) {
	mc, closeFn := relayTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"accepted":1,"duplicates":0,"rejected":0}`))
	})
	defer closeFn()
	res, err := mc.PostRelayTrafficContext(context.Background(), []RelayTrafficBatch{{RuleCode: "r", BootID: "b", Seq: 1}})
	if err != nil {
		t.Fatalf("bare result: %v", err)
	}
	if res.Accepted != 1 {
		t.Fatalf("accepted: %+v", res)
	}
}

// F-N-24-21: more than 500 batches in one call is rejected locally.
func TestFix035RelayTrafficLocalCap(t *testing.T) {
	called := 0
	mc, closeFn := relayTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		called++
		w.Write([]byte(`{"accepted":500}`))
	})
	defer closeFn()
	big := make([]RelayTrafficBatch, 501)
	if _, err := mc.PostRelayTrafficContext(context.Background(), big); err == nil {
		t.Fatal("501 batches accepted")
	}
	if called != 0 {
		t.Fatalf("server called %d times for oversized call", called)
	}
	if _, err := mc.PostRelayTrafficContext(context.Background(), big[:500]); err != nil {
		t.Fatalf("500 batches rejected: %v", err)
	}
	if called != 1 {
		t.Fatalf("server calls = %d, want 1", called)
	}
}

// F-N-24-22: relay config decode is size-capped and trailing-strict.
func TestFix035RelayConfigDecodeLimits(t *testing.T) {
	t.Run("trailing garbage", func(t *testing.T) {
		mc, closeFn := relayTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"protocol":"relay.config.v1","machine_id":9} {"x":1}`))
		})
		defer closeFn()
		if _, err := mc.FetchRelayConfigContext(context.Background()); err == nil {
			t.Fatal("trailing data accepted")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		mc, closeFn := relayTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(strings.Repeat(" ", (10<<20)+1)))
		})
		defer closeFn()
		if _, err := mc.FetchRelayConfigContext(context.Background()); err == nil {
			t.Fatal("oversized body accepted")
		}
	})
}
