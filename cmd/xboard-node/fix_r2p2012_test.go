package main

import (
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
)

// F-N-03-11: parseMemLimit must reject trailing garbage, negatives and
// values whose byte count overflows int64.
func TestParseMemLimitStrict(t *testing.T) {
	valid := map[string]int64{
		"30MiB":  30 << 20,
		"1GiB":   1 << 30,
		"512KiB": 512 << 10,
		"1024":   1024,
		"100B":   100,
		"0":      0,
	}
	for in, want := range valid {
		got, err := parseMemLimit(in)
		if err != nil {
			t.Errorf("parseMemLimit(%q): unexpected error %v", in, err)
		} else if got != want {
			t.Errorf("parseMemLimit(%q) = %d, want %d", in, got, want)
		}
	}
	invalid := []string{
		"12abcMiB",               // trailing garbage after the number
		"12MiBabc",               // garbage after the suffix
		"-5MiB",                  // negative
		"-1024",                  // negative raw bytes
		"1.5GiB",                 // fractional
		"MiB",                    // no number
		"",                       // empty
		"9223372036854775807MiB", // n*mult overflows int64
		"9007199254740992KiB",    // n*mult overflows int64
		"9999999999999999999999", // beyond int64 entirely
	}
	for _, in := range invalid {
		if got, err := parseMemLimit(in); err == nil {
			t.Errorf("parseMemLimit(%q) = %d, want error", in, got)
		}
	}
}

// F-N-03-08: an empty instance slice must yield an error, not a panic.
func TestFirstInstanceEmpty(t *testing.T) {
	if _, err := firstInstance(nil); err == nil {
		t.Fatal("firstInstance(nil): want error")
	}
	if _, err := firstInstance([]*config.Config{}); err == nil {
		t.Fatal("firstInstance(empty): want error")
	}
	cfg := &config.Config{}
	got, err := firstInstance([]*config.Config{cfg})
	if err != nil || got != cfg {
		t.Fatalf("firstInstance([cfg]) = %v, %v", got, err)
	}
}

// F-N-03-10: the reload stop-wait must report timeout honestly so the
// caller can refuse to start a new generation over a live old one.
func TestWaitForGenerationStop(t *testing.T) {
	done := make(chan struct{})
	close(done)
	if !waitForGenerationStop(done, time.Second) {
		t.Fatal("closed doneCh: want true")
	}
	never := make(chan struct{})
	if waitForGenerationStop(never, 20*time.Millisecond) {
		t.Fatal("open doneCh: want false on timeout")
	}
}
