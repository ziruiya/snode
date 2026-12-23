package main

// R2-P3-013 (N-02 P3 cluster) regression tests.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestR3013ParseSHA256SUMSDuplicateRejected(t *testing.T) {
	sum := strings.Repeat("a", 64)
	manifest := sum + "  snode-linux-amd64\n" + sum + "  snode-linux-amd64\n"
	if _, err := parseSHA256SUMS(manifest, "snode-linux-amd64"); err == nil {
		t.Fatal("duplicate manifest entries must be rejected (F-N-02-18)")
	}
	other := strings.Repeat("b", 64)
	manifest2 := sum + "  snode-linux-amd64\n" + other + "  snode-linux-amd64\n"
	if _, err := parseSHA256SUMS(manifest2, "snode-linux-amd64"); err == nil {
		t.Fatal("conflicting duplicate entries must be rejected (F-N-02-18)")
	}
}

func TestR3013ParseOutputStrict(t *testing.T) {
	if _, err := parseOutputStrict([]string{"--bogus"}); err == nil {
		t.Fatal("unknown arg must error (F-N-02-19)")
	}
	if _, err := parseOutputStrict([]string{"--output"}); err == nil {
		t.Fatal("value-less --output must error (F-N-02-19)")
	}
	if out, err := parseOutputStrict([]string{"--output=json"}); err != nil || out != "json" {
		t.Fatalf("--output=json: %q %v", out, err)
	}
	if out, err := parseOutputStrict([]string{"--output", "json"}); err != nil || out != "json" {
		t.Fatalf("--output json: %q %v", out, err)
	}
	if err := runList([]string{"--bogus"}); err == nil {
		t.Fatal("runList --bogus must error (F-N-02-19)")
	}
}

func TestR3013RunRejectsExtraArgs(t *testing.T) {
	for _, args := range [][]string{
		{"status", "extra"},
		{"health", "extra"},
		{"version", "extra"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("run(%v) must reject extra args (F-N-02-06)", args)
		}
	}
}

func TestR3013MergeCredentialsRejectsTruncatingValues(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "credentials.env")
	for _, v := range []string{"a b", "a\tb", "a#b"} {
		if err := mergeCredentials("", dst, "K", v); err == nil {
			t.Fatalf("value %q must be rejected (F-N-02-43)", v)
		}
	}
	if err := mergeCredentials("", dst, "K", "clean-token_1.2"); err != nil {
		t.Fatalf("clean value rejected: %v", err)
	}
}

func TestR3013CompatCorruptNewMetaNotMasked(t *testing.T) {
	dir := t.TempDir()
	newP := filepath.Join(dir, "new.json")
	legacyP := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyP, []byte(`{"version":"v9","instances":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newP, []byte(`{corrupt`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadInstallMetaCompatAt(newP, legacyP); err == nil {
		t.Fatal("corrupt new meta must surface, not fall back (F-N-02-46)")
	}
	if err := os.Remove(newP); err != nil {
		t.Fatal(err)
	}
	meta, err := loadInstallMetaCompatAt(newP, legacyP)
	if err != nil || meta.Version != "v9" {
		t.Fatalf("absent new meta must fall back: %+v %v", meta, err)
	}
}

func TestR3013ProbeHealthzDoesNotFollowRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/healthz", http.StatusFound)
	}))
	defer redir.Close()
	portOf := func(srv *httptest.Server) int {
		n, err := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := probeHealthz(portOf(redir)); got != "down" {
		t.Fatalf("redirected health probe must not be ok, got %q (F-N-02-37)", got)
	}
	if got := probeHealthz(portOf(target)); got != "ok" {
		t.Fatalf("direct health probe: got %q", got)
	}
}

func TestR3013SameRowsComparesFields(t *testing.T) {
	a := []instanceRow{{ID: "i1", Panel: "https://a.example", Mode: "node"}}
	b := []instanceRow{{ID: "i1", Panel: "https://stale.example", Mode: "node"}}
	if sameRowIDs(a, b) {
		t.Fatal("stale panel field must make rows differ (F-N-02-32)")
	}
	if !sameRowIDs(a, a) {
		t.Fatal("identical rows must match")
	}
}

func TestR3013HealthPortStrictArgs(t *testing.T) {
	if err := runConfigHealthPort([]string{"--bogus"}); err == nil {
		t.Fatal("unknown health-port arg must error (F-N-02-44)")
	}
	if err := runConfigHealthPort([]string{"--config"}); err == nil {
		t.Fatal("value-less --config must error (F-N-02-44)")
	}
}

func TestR3013GoMemLimitValidation(t *testing.T) {
	for _, v := range []string{"256MiB", "1GiB", "512", "1.5GiB"} {
		if !validGoMemLimit(v) {
			t.Fatalf("%q must be valid", v)
		}
	}
	for _, v := range []string{"abc", "256XB", "-1GiB", "MiB"} {
		if validGoMemLimit(v) {
			t.Fatalf("%q must be invalid (F-N-02-39)", v)
		}
	}
}

func TestR3013ConfigInitRejectsBadRuntimeValues(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	base := []string{"--mode", "node", "--panel-url", "https://panel.example", "--token", "tok", "--node-id", "1",
		"--config", cfg, "--output", cfg,
		"--credentials-in", filepath.Join(dir, "credentials.env"), "--credentials-out", filepath.Join(dir, "credentials.env"),
		"--meta", filepath.Join(dir, "meta.json"), "--install-root", dir}
	args := append(append([]string{}, base...), "--gogc", "-5")
	if err := runConfigInit(args); err == nil {
		t.Fatal("negative --gogc must error (F-N-02-39)")
	}
	args = append(append([]string{}, base...), "--gomemlimit", "not-a-size")
	if err := runConfigInit(args); err == nil {
		t.Fatal("malformed --gomemlimit must error (F-N-02-39)")
	}
}

func TestR3013ResolveExistingPath(t *testing.T) {
	dir := t.TempDir()
	primary := filepath.Join(dir, "new.yml")
	legacy := filepath.Join(dir, "old.yml")
	if got := resolveExistingPath(primary, legacy); got != primary {
		t.Fatalf("neither exists: got %q want primary", got)
	}
	_ = os.WriteFile(legacy, []byte("x"), 0o600)
	if got := resolveExistingPath(primary, legacy); got != legacy {
		t.Fatalf("legacy only: got %q (F-N-02-33)", got)
	}
	_ = os.WriteFile(primary, []byte("x"), 0o600)
	if got := resolveExistingPath(primary, legacy); got != primary {
		t.Fatalf("both exist: got %q want primary", got)
	}
}

func TestR3013SystemctlStateNeverEmpty(t *testing.T) {
	if got := systemctlState(); got == "" {
		t.Fatal("empty state must be reported as unknown (F-N-02-35)")
	}
}
