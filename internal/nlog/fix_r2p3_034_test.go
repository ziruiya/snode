package nlog

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// F-N-23-24: SetDefault must actually change the Core() prefix.
func TestSetDefaultAffectsCorePrefix(t *testing.T) {
	SetDefault("zz-default-probe")
	defer SetDefault("")
	if got := Core().prefix; got != "zz-default-probe" {
		t.Fatalf("Core().prefix = %q, want %q (SetDefault had no effect)", got, "zz-default-probe")
	}
	SetDefault("")
	if got := Core().prefix; got != "core" {
		t.Fatalf("Core().prefix after reset = %q, want %q", got, "core")
	}
}

// F-N-23-25: StartupSummary.Print must order protocols
// deterministically (sorted), regardless of insertion order.
func TestStartupSummaryPrintDeterministicOrder(t *testing.T) {
	var buf bytes.Buffer
	Init(&buf, slog.LevelDebug, false)
	defer Init(os.Stdout, slog.LevelInfo, true)
	for run := 0; run < 20; run++ {
		buf.Reset()
		s := NewStartupSummary()
		s.AddNode("vless", 8443, 1)
		s.AddNode("trojan", 8444, 1)
		s.AddNode("shadowsocks", 8388, 1)
		s.AddNode("hysteria2", 8445, 1)
		s.Print()
		out := buf.String()
		iT := strings.Index(out, "trojan:")
		iV := strings.Index(out, "vless:")
		iS := strings.Index(out, "shadowsocks:")
		iH := strings.Index(out, "hysteria")
		if !(iH >= 0 && iH < iS && iS < iT && iT < iV) {
			t.Fatalf("run %d: protocol order not sorted: %q", run, out)
		}
	}
}

// F-N-23-26: the package-level event helpers must tolerate a nil
// *NodeLog instead of panicking.
func TestNilNodeLogHelpersDoNotPanic(t *testing.T) {
	ConfigUpdated(nil, 3)
	HotReload(nil, "routes")
	FullRestart(nil, "test")
}
