package nlog

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
)

// F-N-23-22: newlines and ANSI escapes in message/args must be escaped.
func TestFix032FormatMsgSanitizesInjection(t *testing.T) {
	out := formatMsg("hello\nFAKE LINE\x1b[31m", []any{"key", "a\rb\x1b[0m"})
	if strings.Contains(out, "\n") || strings.Contains(out, "\r") || strings.Contains(out, "\x1b") {
		t.Fatalf("unsanitized payload in %q", out)
	}
	if !strings.Contains(out, `\n`) || !strings.Contains(out, `\x1b`) {
		t.Fatalf("expected escaped markers in %q", out)
	}
	if got := formatMsg("plain", nil); got != "plain" {
		t.Fatalf("plain message altered: %q", got)
	}
}

// F-N-23-22 end-to-end: a malicious message produces exactly one line.
func TestFix032LogLineCannotBeForged(t *testing.T) {
	var buf bytes.Buffer
	Init(&buf, slog.LevelDebug, false)
	defer Init(os.Stdout, slog.LevelInfo, true)
	Core().Info("x\n2099-01-01 FORGED\x1b[31m")
	lines := strings.Count(strings.TrimRight(buf.String(), "\n"), "\n") + 1
	if buf.Len() == 0 || lines != 1 {
		t.Fatalf("expected exactly 1 log line, got %d: %q", lines, buf.String())
	}
	if strings.Contains(buf.String(), "\x1b") {
		t.Fatalf("raw escape leaked: %q", buf.String())
	}
}

// F-N-23-23: concurrent logging must not interleave lines or race on
// a non-thread-safe writer (bytes.Buffer). Run with -race.
func TestFix032ConcurrentWritesAreWholeLines(t *testing.T) {
	var buf bytes.Buffer
	Init(&buf, slog.LevelDebug, false)
	defer Init(os.Stdout, slog.LevelInfo, true)

	const goroutines, perG = 8, 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				Core().Info(fmt.Sprintf("g%d-line-%d", g, i))
			}
		}(g)
	}
	wg.Wait()

	out := buf.String()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != goroutines*perG {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perG)
	}
	for _, ln := range lines {
		if !strings.Contains(ln, "-line-") || strings.Count(ln, "[core]") != 1 {
			t.Fatalf("interleaved/corrupt line: %q", ln)
		}
	}
}
