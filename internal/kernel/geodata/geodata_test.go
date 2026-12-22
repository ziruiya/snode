package geodata

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func withExpectedHash(t *testing.T, name string, sum string) {
	t.Helper()
	old, had := expectedSHA256[name]
	expectedSHA256[name] = sum
	t.Cleanup(func() {
		if had {
			expectedSHA256[name] = old
		} else {
			delete(expectedSHA256, name)
		}
	})
}

// F-N-13-09: a download whose digest does not match the pinned
// release digest must be rejected and must not become the live file.
func TestAtomicDownloadVerifiesChecksum(t *testing.T) {
	payload := []byte("fake geo database content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.db")

	if err := atomicDownload(dst, srv.URL, sha256Hex([]byte("something else"))); err == nil {
		t.Fatal("atomicDownload accepted a checksum mismatch")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("mismatched download left a live file behind: %v", err)
	}

	if err := atomicDownload(dst, srv.URL, sha256Hex(payload)); err != nil {
		t.Fatalf("atomicDownload rejected a matching checksum: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded content = %q, %v; want %q", got, err, payload)
	}
}

// F-N-13-10: a zero-byte existing file is not "ready" — Ensure's
// helper must download it; an intact fresh file must be left alone.
func TestEnsureFileZeroByteAndFresh(t *testing.T) {
	payload := []byte("real geo data")
	withExpectedHash(t, "geoip.db", sha256Hex(payload))

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "geoip.db")
	if err := os.WriteFile(dst, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureFile(dir, "geoip.db", srv.URL); err != nil {
		t.Fatalf("ensureFile over zero-byte file: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("zero-byte file: server hits = %d, want 1", hits.Load())
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(payload) {
		t.Fatalf("zero-byte file replaced with %q, want %q", got, payload)
	}

	// Fresh + intact: no further download.
	if err := ensureFile(dir, "geoip.db", srv.URL); err != nil {
		t.Fatalf("ensureFile over fresh file: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("fresh intact file triggered a download: hits = %d", hits.Load())
	}

	// Corrupted content (digest mismatch) must self-heal.
	if err := os.WriteFile(dst, []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ensureFile(dir, "geoip.db", srv.URL); err != nil {
		t.Fatalf("ensureFile over corrupted file: %v", err)
	}
	got, _ = os.ReadFile(dst)
	if string(got) != string(payload) {
		t.Fatalf("corrupted file not healed: %q", got)
	}

	// Stale but intact: a failed refresh keeps the old file and
	// does not error.
	old := time.Now().Add(-2 * maxGeoFileAge)
	if err := os.Chtimes(dst, old, old); err != nil {
		t.Fatal(err)
	}
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer dead.Close()
	if err := ensureFile(dir, "geoip.db", dead.URL); err != nil {
		t.Fatalf("stale refresh failure must keep old file, got error: %v", err)
	}
	got, _ = os.ReadFile(dst)
	if string(got) != string(payload) {
		t.Fatalf("stale refresh failure clobbered the old file: %q", got)
	}
}
