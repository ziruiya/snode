package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-28-01: consecutive failures must escalate the nominal cap
// 1,2,4,8,8 even though shouldSkip drains skipRemaining to 0 before
// each real attempt (the old code derived the cap from the drained
// counter and never escalated past 1).
func TestFixR2P2037BackoffEscalatesAcrossDrainedSkips(t *testing.T) {
	var b apiBackoff
	want := []int{1, 2, 4, 8, 8}
	for i, w := range want {
		// Drain pending skips exactly like the pull/push paths: keep
		// calling shouldSkip until it lets one real attempt through.
		for b.shouldSkip() {
		}
		b.onFailure()
		if b.nominal != w {
			t.Fatalf("failure %d: nominal = %d, want %d", i+1, b.nominal, w)
		}
		if b.skipRemaining < 1 || b.skipRemaining > w {
			t.Fatalf("failure %d: skipRemaining = %d, want within [1,%d]", i+1, b.skipRemaining, w)
		}
	}
	b.onSuccess()
	if b.nominal != 0 || b.skipRemaining != 0 {
		t.Fatalf("onSuccess must reset backoff, got nominal=%d skip=%d", b.nominal, b.skipRemaining)
	}
}

// F-N-28-03: non-positive intervals fall back to defaults; positive
// values pass through unchanged.
func TestFixR2P2037NormalizeIntervalSeconds(t *testing.T) {
	for _, tc := range []struct{ v, def, want int }{
		{-5, 10, 10}, {0, 10, 10}, {1, 10, 1}, {30, 10, 30},
	} {
		if got := normalizeIntervalSeconds(tc.v, tc.def); got != tc.want {
			t.Fatalf("normalizeIntervalSeconds(%d,%d) = %d, want %d", tc.v, tc.def, got, tc.want)
		}
	}
}

type fix037Cert struct {
	pending uint64
	tls     kernel.TLSCert
}

func (c *fix037Cert) Start(context.Context) error { return nil }
func (c *fix037Cert) Stop()                       {}
func (c *fix037Cert) Reconfigure(context.Context, config.CertConfig) (bool, error) {
	return false, nil
}
func (c *fix037Cert) HasCert() bool           { return c.tls.HasCert() }
func (c *fix037Cert) TLSCert() kernel.TLSCert { return c.tls }
func (c *fix037Cert) PendingRenewal() uint64  { return c.pending }
func (c *fix037Cert) ConfirmRenewal(v uint64) {
	if v == c.pending {
		c.pending = 0
	}
}

// F-N-28-06 (no material): a pending renewal with no usable cert must
// never restart the kernel, and retries must back off.
func TestFixR2P2037RenewalWithoutCertNeverRestartsKernel(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cert = &fix037Cert{pending: 7}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastUsers = []model.UserSpec{{ID: 1}}

	s.applyCertificateRenewal()
	if k.startCalls != 0 {
		t.Fatalf("kernel restarted %d times with no cert material", k.startCalls)
	}
	if s.renewalAttempts != 1 || !s.renewalNextTry.After(time.Now()) {
		t.Fatalf("first unconfirmable attempt must schedule a backoff, attempts=%d nextTry=%v", s.renewalAttempts, s.renewalNextTry)
	}
	// Immediate ticks are gated by the backoff.
	s.applyCertificateRenewal()
	if s.renewalAttempts != 1 || k.startCalls != 0 {
		t.Fatalf("backoff gate failed: attempts=%d starts=%d", s.renewalAttempts, k.startCalls)
	}
	// After the backoff expires the delay grows (2s > 1s).
	s.renewalNextTry = time.Now().Add(-time.Second)
	s.applyCertificateRenewal()
	if s.renewalAttempts != 2 || k.startCalls != 0 {
		t.Fatalf("second unconfirmable attempt: attempts=%d starts=%d", s.renewalAttempts, k.startCalls)
	}
	if until := time.Until(s.renewalNextTry); until <= time.Second {
		t.Fatalf("second backoff should exceed 1s, got %v", until)
	}
}

// F-N-28-06 (failing restart): a failed kernel restart for a renewal
// is retried only after the backoff, not on the very next tick.
func TestFixR2P2037RenewalFailedRestartBacksOff(t *testing.T) {
	k := &fakeKernel{running: true, startErr: errors.New("restart failed")}
	s := newTestService(k)
	s.cert = &fix037Cert{pending: 9, tls: kernel.TLSCert{CertPEM: []byte("c"), KeyPEM: []byte("k")}}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastUsers = []model.UserSpec{{ID: 1}}

	s.applyCertificateRenewal()
	s.applyCertificateRenewal()
	if k.startCalls != 1 {
		t.Fatalf("failed renewal restart must back off, startCalls=%d, want 1", k.startCalls)
	}
	s.renewalNextTry = time.Now().Add(-time.Second)
	s.applyCertificateRenewal()
	if k.startCalls != 2 {
		t.Fatalf("renewal restart must retry after backoff, startCalls=%d, want 2", k.startCalls)
	}
}
