package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// R2-P1-09 / cluster DB-03 + F-N-02-08 coverage: download-base
// validation, redirect downgrade policy, and the service-passthrough
// flag whitelist.

func TestR2P109ValidateDownloadBase(t *testing.T) {
	cases := []struct {
		name     string
		base     string
		insecure string
		wantErr  bool
	}{
		{"default base", "", "", false},
		{"https override", "https://example.com/releases", "", false},
		{"https override trailing slash", "https://example.com/releases/", "", false},
		{"whitespace padded https", "  https://example.com/releases  ", "", false},
		{"http rejected without opt-in", "http://example.com/releases", "", true},
		{"http rejected with opt-in 0", "http://example.com/releases", "0", true},
		{"http allowed with opt-in", "http://example.com/releases", "1", false},
		{"ftp scheme rejected", "ftp://example.com/releases", "1", true},
		{"no scheme rejected", "example.com/releases", "", true},
		{"userinfo rejected", "https://user:pass@example.com/releases", "", true},
		{"empty host rejected", "https:///releases", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SNODE_DOWNLOAD_BASE", tc.base)
			t.Setenv("SNODE_ALLOW_INSECURE_DOWNLOAD", tc.insecure)
			err := validateDownloadBase()
			if tc.wantErr && err == nil {
				t.Fatalf("validateDownloadBase() = nil, want error (base=%q insecure=%q)", tc.base, tc.insecure)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validateDownloadBase() = %v, want nil (base=%q insecure=%q)", err, tc.base, tc.insecure)
			}
		})
	}
}

func TestR2P109RedirectPolicy(t *testing.T) {
	mustParse := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return &http.Request{URL: u}
	}
	client := downloadHTTPClient(time.Second)
	if client.CheckRedirect == nil {
		t.Fatal("downloadHTTPClient has no CheckRedirect")
	}
	origin := mustParse("https://example.com/releases/latest/download/SHA256SUMS")

	// https -> https is fine.
	if err := client.CheckRedirect(mustParse("https://cdn.example.com/SHA256SUMS"), []*http.Request{origin}); err != nil {
		t.Fatalf("https->https redirect rejected: %v", err)
	}
	// https -> http downgrade is refused.
	if err := client.CheckRedirect(mustParse("http://cdn.example.com/SHA256SUMS"), []*http.Request{origin}); err == nil {
		t.Fatal("https->http redirect was allowed, want refusal")
	}
	// Redirect target carrying userinfo is refused.
	if err := client.CheckRedirect(mustParse("https://user:pass@cdn.example.com/x"), []*http.Request{origin}); err == nil {
		t.Fatal("redirect to userinfo URL was allowed, want refusal")
	}
	// More than 10 redirects is refused.
	via := make([]*http.Request, 10)
	for i := range via {
		via[i] = origin
	}
	if err := client.CheckRedirect(mustParse("https://cdn.example.com/x"), via); err == nil {
		t.Fatal("11th redirect was allowed, want refusal")
	}
	// With the explicit insecure opt-in, an http target is tolerated.
	t.Setenv("SNODE_ALLOW_INSECURE_DOWNLOAD", "1")
	if err := client.CheckRedirect(mustParse("http://cdn.example.com/SHA256SUMS"), []*http.Request{origin}); err != nil {
		t.Fatalf("http redirect with insecure opt-in rejected: %v", err)
	}
}

func TestR2P109ValidateServicePassthroughWhitelist(t *testing.T) {
	accept := [][]string{
		{"--no-pager"},
		{"-n", "50"},
		{"--lines=25"},
		{"--since", "2024-01-01 00:00:00"},
		{"--until=2024-01-02"},
		{"--output=json"},
		{"-o", "short-iso"},
		{"-f"},
		{"--follow"},
		{"--full"},
		{"-l"},
		{"--no-pager", "-n", "100"},
		{"-p", "3"},
		{"--priority=err"},
	}
	for _, args := range accept {
		if err := validateServicePassthrough(args); err != nil {
			t.Errorf("validateServicePassthrough(%q) = %v, want nil", args, err)
		}
	}
	reject := [][]string{
		{"--host", "example.com"},
		{"--host=example.com"},
		{"--root=/"},
		{"--file=/etc/passwd"},
		{"--directory=/etc"},
		{"--no-block"},
		{"--job-mode=replace"},
		{"-M", "container"},
		{"--machine=x"},
		{"-H", "example.com"},
		{"--boot"},
		{"other.service"},
		{"-n", "abc"},
		{"--output=bogus"},
		{"--lines"},
		{"--full=true"},
		{"--since", "-1h"},
		{"-"},
		{"--"},
	}
	for _, args := range reject {
		if err := validateServicePassthrough(args); err == nil {
			t.Errorf("validateServicePassthrough(%q) = nil, want error", args)
		}
	}
}
