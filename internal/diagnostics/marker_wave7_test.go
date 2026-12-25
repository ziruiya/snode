package diagnostics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wave7ValidFirstInitMarker is a contract-v1 marker fixture
// (F-N-07-10): prefix plus a 64-char lowercase hex nonce.
const wave7ValidFirstInitMarker = "xboard-node-first-init/v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestWave7FirstInitMarkerContentContract(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, FirstInitMarkerName)
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(marker, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"valid v1", wave7ValidFirstInitMarker, true},
		{"valid v1 trailing newline", wave7ValidFirstInitMarker + "\n", true},
		{"empty file", "", false},
		{"void tombstone", firstInitMarkerVoid, false},
		{"arbitrary authorization word", "authorization", false},
		{"short nonce", "xboard-node-first-init/v1:abcd", false},
		{"uppercase nonce", "xboard-node-first-init/v1:" + strings.Repeat("A", 64), false},
		{"non-hex nonce", "xboard-node-first-init/v1:" + strings.Repeat("g", 64), false},
		{"extra line", wave7ValidFirstInitMarker + "\nextra", false},
		{"prefix only", "xboard-node-first-init/v1:", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			write(tc.content)
			if got := firstInitMarkerAuthorizes(marker); got != tc.want {
				t.Fatalf("content %q: authorizes=%v, want %v", tc.content, got, tc.want)
			}
		})
	}
	// A spent marker never authorizes, even with valid v1 content.
	write(wave7ValidFirstInitMarker)
	if err := os.WriteFile(marker+".spent", []byte("tombstone"), 0o600); err != nil {
		t.Fatal(err)
	}
	if firstInitMarkerAuthorizes(marker) {
		t.Fatal("spent marker with valid content authorized initialization")
	}
}
