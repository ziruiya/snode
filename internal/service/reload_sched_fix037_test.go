package service

import (
	"context"
	"testing"

	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// F-N-26-23: the material hash must be domain-separated — shifting
// the cert/key boundary must change the hash.
func TestFix037TLSMaterialHashBoundaryShift(t *testing.T) {
	a := tlsMaterialHash(kernel.TLSCert{CertPEM: []byte("AB"), KeyPEM: []byte("C")})
	b := tlsMaterialHash(kernel.TLSCert{CertPEM: []byte("A"), KeyPEM: []byte("BC")})
	if a == "" || a == b {
		t.Fatalf("boundary-shifted materials hash identically: %q vs %q", a, b)
	}
	if got := tlsMaterialHash(kernel.TLSCert{}); got != "" {
		t.Fatalf("empty material hash = %q, want empty", got)
	}
}

// F-N-26-24: once a baseline exists, unloading the material (or
// loading it after an empty baseline) is a security change.
func TestFix037TLSUnloadIsSecuritySensitive(t *testing.T) {
	s, _ := schedService(t)
	stub := &stubCertManager{tls: kernel.TLSCert{CertPEM: []byte("cert"), KeyPEM: []byte("key")}}
	s.cert = stub
	s.lastTLSHash = tlsMaterialHash(stub.tls)
	s.lastTLSHashSet = true
	if s.isSecuritySensitiveApply(nil) {
		t.Fatal("unchanged material classified sensitive")
	}
	stub.tls = kernel.TLSCert{} // material unloaded
	if !s.isSecuritySensitiveApply(nil) {
		t.Fatal("TLS material unload not classified as security-sensitive")
	}
	// Empty baseline established, material loaded afterwards.
	s.lastTLSHash, s.lastTLSHashSet = "", true
	stub.tls = kernel.TLSCert{CertPEM: []byte("cert"), KeyPEM: []byte("key")}
	if !s.isSecuritySensitiveApply(nil) {
		t.Fatal("TLS material load after empty baseline not classified as security-sensitive")
	}
}

// F-N-26-25: the nil/empty convention is pinned — nil carries no
// user set (not sensitive), a non-nil empty set is a full revocation
// (sensitive). Caller evidence: bootstrap, WS config-only and
// non-combined pull applies all pass nil for "no user set".
func TestFix037NilUsersConvention(t *testing.T) {
	s, _ := schedService(t) // one applied user: ID 1
	if s.isSecuritySensitiveApply(nil) {
		t.Fatal("nil users (no user set carried) classified sensitive")
	}
	if !s.isSecuritySensitiveApply([]model.UserSpec{}) {
		t.Fatal("non-nil empty user set (full revocation) not classified sensitive")
	}
}

// F-N-26-26: a zero-value Service must fail closed, not panic, at
// the apply funnel and the classifier.
func TestFix037ZeroValueServiceFailsClosed(t *testing.T) {
	s := &Service{}
	if s.isSecuritySensitiveApply(nil) {
		t.Fatal("zero-value classifier returned sensitive")
	}
	candidate := &model.NodeSpec{Protocol: "vless", ServerPort: 4001}
	if got := s.applyConfig(context.Background(), candidate, "hash-037", nil, nil); got != configApplyFailed {
		t.Fatalf("zero-value applyConfig = %v, want failed (fail-closed, no panic)", got)
	}
}

// F-N-26-27: duplicate IDs are compared as multisets — a duplicate
// must not mask a revocation or a rotation of its sibling.
func TestFix037DuplicateIDsMultiset(t *testing.T) {
	s, _ := schedService(t)
	s.appliedState.Users = []model.UserSpec{
		{ID: 1, UUID: "uuid-a"},
		{ID: 1, UUID: "uuid-b"},
	}
	cases := []struct {
		name  string
		users []model.UserSpec
		want  bool
	}{
		{"both duplicates kept", []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-b"}}, false},
		{"one duplicate revoked", []model.UserSpec{{ID: 1, UUID: "uuid-a"}}, true},
		{"one duplicate rotated behind sibling", []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-c"}}, true},
		{"extra copy of same uuid added", []model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-b"}, {ID: 1, UUID: "uuid-a"}}, true},
	}
	for _, tc := range cases {
		if got := s.isSecuritySensitiveApply(tc.users); got != tc.want {
			t.Errorf("%s: isSecuritySensitiveApply = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// F-N-26-27 (same-UUID duplicates): two applied copies of one
// (ID, UUID) pair, one copy incoming — the other copy was revoked.
func TestFix037DuplicateSameUUIDRevocation(t *testing.T) {
	s, _ := schedService(t)
	s.appliedState.Users = []model.UserSpec{
		{ID: 1, UUID: "uuid-a"},
		{ID: 1, UUID: "uuid-a"},
	}
	if !s.isSecuritySensitiveApply([]model.UserSpec{{ID: 1, UUID: "uuid-a"}}) {
		t.Fatal("revocation of one of two identical (ID, UUID) copies was masked")
	}
	if s.isSecuritySensitiveApply([]model.UserSpec{{ID: 1, UUID: "uuid-a"}, {ID: 1, UUID: "uuid-a"}}) {
		t.Fatal("both copies kept but classified sensitive")
	}
}
