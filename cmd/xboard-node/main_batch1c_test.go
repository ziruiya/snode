package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestGenerationLeaseProcess(t *testing.T) {
	if path := os.Getenv("XBOARD_LEASE_TEST_CONFIG"); path != "" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = []string{os.Args[0], "-c", path}
		main()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}
	}()
	// F-N-03-14: the probe listener is closed before the agent
	// process binds the port itself, so another process can win the
	// race for the port in between (TOCTOU) and the agent then never
	// becomes ready. The port therefore lives in an atomic (the mock
	// panel serves the current value on every /config request), the
	// startup below re-probes a fresh port and retries when the
	// agent does not become ready, and the takeover start re-probes
	// as well — a stolen port now costs one retry, not a flaky
	// failure.
	var port atomic.Int64
	proxyAddr := ""
	probePort := func() {
		t.Helper()
		portProbe, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		proxyAddr = portProbe.Addr().String()
		port.Store(int64(portProbe.Addr().(*net.TCPAddr).Port))
		portProbe.Close()
	}
	probePort()

	type frame struct {
		Event string          `json:"event"`
		Data  json.RawMessage `json:"data"`
	}
	type observation struct {
		session int64
		data    string
	}
	connections := make(chan *websocket.Conn, 8)
	reports := make(chan observation, 16)
	var requests, sessions, closed atomic.Int64
	upgrader := websocket.Upgrader{}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		id := sessions.Add(1)
		defer closed.Add(1)
		defer conn.Close()
		if conn.WriteJSON(frame{Event: "auth.success", Data: json.RawMessage(`{"machine_id":1,"node_ids":[1]}`)}) != nil {
			return
		}
		connections <- conn
		for {
			var msg frame
			if conn.ReadJSON(&msg) != nil {
				return
			}
			if msg.Event == "report.devices" {
				reports <- observation{id, string(msg.Data)}
			}
		}
	})
	mux.HandleFunc("/api/v2/server/machine/nodes", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"nodes":[{"id":1,"type":"http","name":"lease-test"}]}`)
	})
	mux.HandleFunc("/api/v2/server/handshake", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"ws://%s/ws"},"settings":{"push_interval":60}}`, r.Host)
	})
	mux.HandleFunc("/api/v2/server/config", func(w http.ResponseWriter, _ *http.Request) {
		// FIX2-N1: panel-issued custom_routes no longer precede the
		// private-range block, so this mock panel must not rely on
		// them to reach the loopback echo target; the allow rule is
		// provided as a LOCAL kernel custom_route in agent.yaml below.
		fmt.Fprintf(w, `{"protocol":"http","listen_ip":"127.0.0.1","server_port":%d,"state_revision":7}`, port.Load())
	})
	mux.HandleFunc("/api/v2/server/user", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"state_revision":8,"users":[{"id":17,"uuid":"test-user"}]}`)
	})
	dir := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		mux.ServeHTTP(w, r)
	}))
	defer server.Close()
	path := filepath.Join(dir, "agent.yaml")
	cfg := fmt.Sprintf("panel:\n  url: %q\nmachine:\n  machine_id: 1\n  token: local-test\nkernel:\n  type: singbox\n  config_dir: %q\n  custom_route:\n    - ip_cidr: [\"127.0.0.1/32\"]\n      outbound: \"direct\"\nnode:\n  device_report_interval: 1\nws:\n  backoff_initial: 1\n", server.URL, dir)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	command := func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGenerationLeaseProcess$")
		cmd.Env = append(os.Environ(), "XBOARD_LEASE_TEST_CONFIG="+path)
		return cmd
	}
	start := func() func() {
		t.Helper()
		cmd := command(ctx)
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = cmd.Process.Signal(syscall.SIGTERM)
			if err := cmd.Wait(); err != nil {
				t.Errorf("agent shut down with %v\n%s", err, output.String())
			}
		}
		t.Cleanup(stop)
		return stop
	}
	waitConnection := func() *websocket.Conn {
		t.Helper()
		select {
		case c := <-connections:
			return c
		case <-ctx.Done():
			t.Fatal("agent did not connect to the loopback panel")
			return nil
		}
	}
	// Start the agent. If the probed port was stolen between probe
	// and bind (F-N-03-14), the proxy never becomes ready: stop the
	// attempt, probe a fresh port and retry instead of failing.
	var stop func()
	var proxy net.Conn
	for attempt := 1; ; attempt++ {
		stopAttempt := start()
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			proxy, err = net.DialTimeout("tcp4", proxyAddr, 100*time.Millisecond)
			if err == nil {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if err == nil {
			stop = stopAttempt
			break
		}
		stopAttempt()
		if attempt == 3 {
			t.Fatalf("proxy never became ready after %d attempts: %v", attempt, err)
		}
		probePort()
	}
	defer proxy.Close()
	_ = proxy.SetDeadline(time.Now().Add(20 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("test-user:test-user"))
	fmt.Fprintf(proxy, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", echo.Addr(), echo.Addr(), auth)
	reader := bufio.NewReader(proxy)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("proxy CONNECT response: %v, %v", response, err)
	}
	assertProxy := func(message string) {
		t.Helper()
		if _, err := io.WriteString(proxy, message); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(message))
		if _, err := io.ReadFull(reader, got); err != nil || string(got) != message {
			t.Fatalf("existing proxy connection: received %q, error %v", got, err)
		}
	}
	const want = `{"alive_complete":true,"devices":{"17":["127.0.0.1"]},"node_id":1}`
	waitDevice := func(session int64, requireFirst bool) string {
		t.Helper()
		for {
			select {
			case report := <-reports:
				if report.session != session {
					continue
				}
				if report.data == want {
					return report.data
				}
				if requireFirst {
					t.Fatalf("first snapshot after reconnect = %s, want %s", report.data, want)
				}
			case <-ctx.Done():
				t.Fatal("panel never received the live device")
			}
		}
	}
	// The live session id is learned from the report stream itself:
	// with a burnt retry attempt (F-N-03-14) the successful attempt's
	// session is not necessarily number 1.
	waitDeviceAny := func() (int64, string) {
		t.Helper()
		for {
			select {
			case report := <-reports:
				if report.data == want {
					return report.session, report.data
				}
			case <-ctx.Done():
				t.Fatal("panel never received the live device")
				return 0, ""
			}
		}
	}
	assertProxy("before")
	firstSession, before := waitDeviceAny()
	// Connections are queued in session order, so the
	// firstSession-th queued connection is the live agent's current
	// one; any earlier ones belong to burnt attempts.
	var firstWS *websocket.Conn
	for n := int64(0); n < firstSession; n++ {
		firstWS = waitConnection()
	}
	// Close counters are asserted relative to this point, so a burnt
	// retry attempt cannot skew them.
	closedAtStart := closed.Load()
	requestCount := requests.Load()
	loserCtx, stopLoser := context.WithTimeout(ctx, 3*time.Second)
	defer stopLoser()
	output, err := command(loserCtx).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != exitGenerationLease ||
		strings.Count(string(output), "relay cannot acquire traffic state") != 1 {
		t.Fatalf("duplicate startup = %v, output %s", err, output)
	}
	if requests.Load() != requestCount || sessions.Load() != firstSession || closed.Load() != closedAtStart {
		t.Fatal("duplicate startup contacted the panel or disturbed the first WS connection")
	}
	assertProxy("after")
	firstWS.Close()
	waitConnection()
	if after := waitDevice(firstSession+1, true); after != before {
		t.Fatalf("device table changed from %s to %s", before, after)
	}
	assertProxy("reconnected")
	stop()
	// The released port can be grabbed before the takeover process
	// binds it (F-N-03-14): probe a fresh one for this start too.
	probePort()
	stopNext := start()
	waitConnection()
	if sessions.Load() != firstSession+2 {
		t.Fatalf("takeover opened %d total sessions, want %d", sessions.Load(), firstSession+2)
	}
	stopNext()
}
