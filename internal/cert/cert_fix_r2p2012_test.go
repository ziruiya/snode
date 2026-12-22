package cert

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
)

func generateRSAPair(t *testing.T, bits int, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.test"},
		DNSNames:     []string{"example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM
}

// F-N-03-19: validateKeyPair must reject expired / not-yet-valid certs
// and weak keys, while still accepting healthy material.
func TestValidateKeyPairRejectsExpiredAndWeak(t *testing.T) {
	now := time.Now()
	// Healthy P-256 pair (helper from cert_persisted_expiry_test.go).
	certPEM, keyPEM := generatePairWithValidity(t, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("healthy pair rejected: %v", err)
	}
	// Expired.
	certPEM, keyPEM = generatePairWithValidity(t, now.Add(-48*time.Hour), now.Add(-time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err == nil {
		t.Fatal("expired pair accepted")
	}
	// Not yet valid.
	certPEM, keyPEM = generatePairWithValidity(t, now.Add(time.Hour), now.Add(48*time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err == nil {
		t.Fatal("not-yet-valid pair accepted")
	}
	// Weak RSA-1024.
	certPEM, keyPEM = generateRSAPair(t, 1024, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err == nil {
		t.Fatal("RSA-1024 pair accepted")
	}
	// Healthy RSA-2048.
	certPEM, keyPEM = generateRSAPair(t, 2048, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	if err := validateKeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("RSA-2048 pair rejected: %v", err)
	}
}

// F-N-03-16: a pre-planted symlink or wide-permission file at the old
// fixed tmp path must not redirect or widen the persisted key, and the
// final file must carry exactly the requested mode.
func TestAtomicWriteFileIgnoresPreplantedTmp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "key.pem")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("victim"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Attacker pre-plants path+".tmp" as a symlink to the victim and as
	// a wide-permission regular file for the cert path.
	if err := os.Symlink(victim, target+".tmp"); err != nil {
		t.Fatal(err)
	}
	certTarget := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certTarget+".tmp", []byte("stale"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteFile(target, []byte("secret-key"), 0o600); err != nil {
		t.Fatalf("atomicWriteFile key: %v", err)
	}
	if err := atomicWriteFile(certTarget, []byte("cert"), 0o644); err != nil {
		t.Fatalf("atomicWriteFile cert: %v", err)
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "victim" {
		t.Fatalf("victim modified via symlink: %q, %v", got, err)
	}
	got, err = os.ReadFile(target)
	if err != nil || string(got) != "secret-key" {
		t.Fatalf("target content = %q, %v", got, err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", fi.Mode().Perm())
	}
	fi, err = os.Stat(certTarget)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("cert mode = %o, want 644", fi.Mode().Perm())
	}
	// No temp litter left behind by the writes themselves.
	entries, err := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("leftover temp files: %v, %v", entries, err)
	}
}

// F-N-03-16: concurrent persistPEM calls for the same directory must
// not trample each other's temp files (run under -race in CI as well).
func TestPersistPEMConcurrent(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(config.CertConfig{CertDir: dir})
	certPEM, keyPEM := generatePairWithValidity(t, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				m.persistPEM(certPEM, keyPEM)
			}
		}()
	}
	wg.Wait()
	got, err := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err != nil || string(got) != string(keyPEM) {
		t.Fatalf("persisted key corrupted: %v", err)
	}
}

// F-N-03-17: PendingRenewal/ConfirmRenewal are safe under concurrent
// use and confirmation is monotonic (run under -race).
func TestRenewalConfirmConcurrent(t *testing.T) {
	m := NewManager(config.CertConfig{})
	m.renewalVersion.Store(16)
	var wg sync.WaitGroup
	for v := uint64(1); v <= 16; v++ {
		wg.Add(1)
		go func(v uint64) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = m.PendingRenewal()
				m.ConfirmRenewal(v)
			}
		}(v)
	}
	wg.Wait()
	if got := m.PendingRenewal(); got != 0 {
		t.Fatalf("PendingRenewal after confirming all = %d, want 0", got)
	}
	// A stale lower confirmation must not regress the watermark.
	m.ConfirmRenewal(3)
	if got := m.PendingRenewal(); got != 0 {
		t.Fatalf("PendingRenewal after stale confirm = %d, want 0", got)
	}
	m.renewalVersion.Add(1)
	if got := m.PendingRenewal(); got != 17 {
		t.Fatalf("PendingRenewal after new renewal = %d, want 17", got)
	}
}
