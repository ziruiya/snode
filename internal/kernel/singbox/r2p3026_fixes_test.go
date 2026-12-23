package singbox

// R2-P3-026 (N-15 singles) regression tests for the two findings
// whose defect is invisible to the pre-existing tests:
//   - F-N-15-19: HTTP Basic credentials must be encoded with the
//     standard base64 alphabet, not the URL-safe one;
//   - F-N-15-23: the FIX-N5 route mirror must match port lists in
//     the JSON-decoded representation ([]any of float64), not only
//     the in-process []int representation.

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestR2P3026BasicAuthUsesStandardEncoding(t *testing.T) {
	// Probe credentials whose "user:password" bytes encode
	// differently under the two alphabets: 0xfb 0xff ':' 'x'
	// yields '+' and '/' under StdEncoding, '-' and '_' under
	// URLEncoding.
	got := basicAuthValue("\xfb\xff", "x")
	if want := "+/86eA=="; got != want {
		t.Fatalf("basicAuthValue() = %q, want standard-alphabet %q", got, want)
	}
	if url := base64.URLEncoding.EncodeToString([]byte("\xfb\xff:x")); got == url {
		t.Fatalf("basicAuthValue() = %q, identical to the URL-safe encoding", got)
	}
	decoded, err := base64.StdEncoding.DecodeString(got)
	if err != nil || string(decoded) != "\xfb\xff:x" {
		t.Fatalf("standard decoding of %q = %q, %v", got, decoded, err)
	}
}

func TestR2P3026MirrorMatchesJSONDecodedPorts(t *testing.T) {
	// A raw route exactly as it arrives from a JSON config file:
	// numbers decode as float64 inside []any.
	var raw map[string]any
	if err := json.Unmarshal([]byte(`{"ip_cidr":["127.0.0.1/32"],"port":[8080],"outbound":"direct"}`), &raw); err != nil {
		t.Fatal(err)
	}
	rules := []M{M(raw)}
	outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 8080})
	if !ok || outbound != "direct" {
		t.Fatalf("JSON-shaped port rule: first outbound = %q (matched %v), want direct", outbound, ok)
	}
	// A different port must still NOT match.
	if outbound, ok := fixN5FirstOutbound(rules, fixN5Flow{ip: "127.0.0.1", network: "tcp", port: 9090}); ok {
		t.Fatalf("JSON-shaped port rule matched port 9090: outbound %q", outbound)
	}

	// source_port in JSON representation, same fidelity gap.
	var rawSource map[string]any
	if err := json.Unmarshal([]byte(`{"source_port":[1053],"outbound":"direct"}`), &rawSource); err != nil {
		t.Fatal(err)
	}
	outbound, ok = fixN5FirstOutbound([]M{M(rawSource)}, fixN5Flow{network: "udp", srcPort: 1053})
	if !ok || outbound != "direct" {
		t.Fatalf("JSON-shaped source_port rule: first outbound = %q (matched %v), want direct", outbound, ok)
	}
}
