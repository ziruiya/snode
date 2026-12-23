package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// F-N-03-02: captureStdout must return the full output even when it
// exceeds the old 4096-byte single-Read cap.
func TestR2P3014CaptureStdoutLongOutput(t *testing.T) {
	want := strings.Repeat("0123456789abcdef", 512) // 8192 bytes > 4096 cap
	got := captureStdout(t, func() { fmt.Print(want) })
	if got != want {
		t.Fatalf("captured %d bytes, want %d (output truncated or corrupted)", len(got), len(want))
	}
}

// F-N-03-02: a panicking fn must not leave os.Stdout redirected into
// the capture pipe for the rest of the test process.
func TestR2P3014CaptureStdoutRestoresStdoutOnPanic(t *testing.T) {
	before := os.Stdout
	func() {
		defer func() { _ = recover() }()
		captureStdout(t, func() { panic("boom") })
	}()
	if os.Stdout != before {
		t.Fatal("os.Stdout was not restored after fn panicked")
	}
}
