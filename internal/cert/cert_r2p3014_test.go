package cert

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-03-20: Stop must cancel the ACME background work (the
// ManageAsync renewal goroutine runs under the derived context stored
// in acmeCancel) even when the caller never cancels the context it
// passed to Start. Previously Stop was a no-op and the goroutine
// leaked.
func TestR2P3014StopCancelsACMEBackground(t *testing.T) {
	m := NewManager(config.CertConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	m.acmeCancel = cancel
	m.acmeStarted = true
	m.Stop()
	if ctx.Err() == nil {
		t.Fatal("Stop did not cancel the ACME background context")
	}
	if m.acmeStarted {
		t.Fatal("acmeStarted still set after Stop")
	}
	if m.acmeCancel != nil {
		t.Fatal("acmeCancel not cleared after Stop")
	}
	m.Stop() // idempotent: no panic, no resurrection
	if ctx.Err() == nil {
		t.Fatal("ACME context resurrected by a second Stop")
	}
}

// F-N-03-21: a persisted certificate whose validity has not begun yet
// must be rejected just like an expired one.
func TestR2P3014ValidatePersistedCertLifetimeNotYetValid(t *testing.T) {
	now := time.Now()
	certPEM, _ := generatePairWithValidity(t, now.Add(time.Hour), now.Add(90*24*time.Hour))
	if err := validatePersistedCertLifetime(certPEM, now); err == nil {
		t.Fatal("not-yet-valid persisted certificate was accepted")
	}
}

func TestR2P3014LoadPersistedPEMRejectsNotYetValid(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM := generatePairWithValidity(t, now.Add(time.Hour), now.Add(90*24*time.Hour))
	dir := t.TempDir()
	seedPersisted(t, dir, certPEM, keyPEM)
	m := NewManager(config.CertConfig{CertDir: dir})
	if m.loadPersistedPEM() {
		t.Fatal("loadPersistedPEM loaded a not-yet-valid certificate")
	}
	if m.HasCert() {
		t.Fatal("HasCert true after rejecting not-yet-valid material")
	}
}

// F-N-03-23: the IP-literal regression must be exercised through
// Start's own branch — dns mode with an IP domain must skip
// buildDNSSolver entirely (this manager deliberately has no DNS
// provider configured, so taking the DNS-01 branch would fail with a
// dns_provider error), while a real domain in dns mode must still go
// through buildDNSSolver. Start is expected to fail later inside
// ACME issuance (no reachable CA in the test environment); only the
// branch taken is asserted.
func TestR2P3014StartDNSModeIPDomainSkipsDNSSolver(t *testing.T) {
	m := NewManager(config.CertConfig{
		CertMode: "dns", Domain: "203.0.113.10", Email: "ops@example.com",
		CertDir: t.TempDir(),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := m.Start(ctx)
	if err == nil {
		t.Fatal("Start unexpectedly succeeded; want an ACME issuance error past the branch")
	}
	if strings.Contains(err.Error(), "dns_provider") || strings.Contains(err.Error(), "build dns solver") {
		t.Fatalf("Start took the DNS-01 branch for an IP-literal domain: %v", err)
	}
}

func TestR2P3014StartDNSModeDomainStillRequiresSolver(t *testing.T) {
	m := NewManager(config.CertConfig{
		CertMode: "dns", Domain: "node.example.com", Email: "ops@example.com",
		CertDir: t.TempDir(),
	})
	err := m.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "dns_provider is required") {
		t.Fatalf("Start for a real domain without a provider = %v, want the dns_provider error", err)
	}
}
