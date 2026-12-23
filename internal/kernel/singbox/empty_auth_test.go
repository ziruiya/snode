package singbox

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	singM "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"

	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/kernel"
	"github.com/ziruiya/xboard-node/internal/model"
)

// listenOrSkip is the single listen-failure policy for this file
// (F-N-15-17): permission errors (EPERM/EACCES in restricted
// sandboxes) skip — visibly, via t.Skipf — and every other error
// is fatal. Previously only the tcp4 echo listen skipped while
// the tcp6 reservation listen fataled on the same condition.
func listenOrSkip(t *testing.T, network, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen(network, address)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback socket unavailable (%s %s): %v", network, address, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func TestEmptyAuthInbound(t *testing.T) {
	for _, protocol := range []string{"socks", "http"} {
		t.Run(protocol, func(t *testing.T) {
			echo := listenOrSkip(t, "tcp4", "127.0.0.1:0")
			defer echo.Close()
			go func() {
				for {
					conn, err := echo.Accept()
					if err != nil {
						return
					}
					go func() {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}()
				}
			}()

			spec := model.NodeSpec{Protocol: protocol}
			// FIX2-N1: only LOCAL config routes may precede the
			// private-IP block, so the echo allow rule lives in the
			// local kernel config, not in the panel-issued spec.
			localAllow := []map[string]any{
				// Allow only the local echo target through the default private-IP block.
				{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{echo.Addr().(*net.TCPAddr).Port}, "outbound": "direct"},
			}
			users := []model.UserSpec{{ID: 1, UUID: "local-test-user"}}
			username := users[0].UUID
			// F-N-15-16: reserving a port and releasing it before
			// sing-box rebinds leaves a TOCTOU window in which
			// another process can claim the port and fail the
			// bind. Retry the reserve+start cycle on a fresh port
			// instead of failing the test for a lost race.
			var s *SingBox
			var address string
			for attempt := 0; attempt < 8; attempt++ {
				reserved := listenOrSkip(t, "tcp6", "[::]:0")
				port := reserved.Addr().(*net.TCPAddr).Port
				reserved.Close()
				spec.ServerPort = port
				address = fmt.Sprintf("127.0.0.1:%d", port)
				s = New(config.KernelConfig{LogLevel: "warn", CustomRoute: localAllow})
				s.platform = batch5Platform{}
				if err := s.Start(&spec, nil, kernel.TLSCert{}); err == nil {
					break
				} else {
					t.Logf("start attempt %d on reserved port %d failed: %v (retrying on a fresh port)", attempt, port, err)
					s.Stop()
					s = nil
				}
			}
			if s == nil {
				t.Fatal("sing-box did not start on any reserved port after 8 attempts")
			}
			defer s.Stop()
			instance := s.box

			connect := func(name, password string) (net.Conn, error) {
				return connectAuthTestProxy(protocol, address, echo.Addr().String(), name, password)
			}
			assertClosed := func(t *testing.T, state string) {
				t.Helper()
				// F-N-15-18: a single dial racing the listener
				// close (notably via the Reload clear path) can
				// observe a timeout or a not-yet-closed listener.
				// Poll until every credential set is refused or
				// the 3s budget expires, then fail with the last
				// observed error.
				deadline := time.Now().Add(3 * time.Second)
				for {
					var lastErr error
					var lastCredentials [2]string
					allRefused := true
					for _, credentials := range [][2]string{{"", ""}, {username, "wrong"}, {username, username}} {
						conn, err := connect(credentials[0], credentials[1])
						if conn != nil {
							conn.Close()
						}
						if !errors.Is(err, syscall.ECONNREFUSED) {
							allRefused = false
							lastErr = err
							lastCredentials = credentials
						}
					}
					if allRefused {
						return
					}
					if time.Now().After(deadline) {
						t.Fatalf("%s: expected closed listener for credentials %q, got %v", state, lastCredentials, lastErr)
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
			assertAuthenticated := func(t *testing.T) net.Conn {
				t.Helper()
				for _, credentials := range [][2]string{{"", ""}, {username, "wrong"}} {
					conn, err := connect(credentials[0], credentials[1])
					if conn != nil {
						conn.Close()
					}
					want := "HTTP CONNECT status 407"
					if protocol == "socks" {
						want = "incorrect user name or password"
						if credentials[0] == "" {
							want = "unsupported auth method: 255"
						}
					}
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("expected authentication rejection for %q, got %v", credentials, err)
					}
				}
				conn, err := connect(username, username)
				if err != nil {
					t.Fatal(err)
				}
				if err := authTestEcho(conn, "before clear"); err != nil {
					conn.Close()
					t.Fatal(err)
				}
				return conn
			}

			assertClosed(t, "empty startup")
			if _, err := s.AddUsers(users); err != nil {
				t.Fatal(err)
			}
			for _, clear := range []struct {
				name string
				run  func() error
			}{
				{"UpdateUsers", func() error { _, _, err := s.UpdateUsers(nil); return err }},
				{"RemoveUsers", func() error { _, err := s.RemoveUsers(users); return err }},
				{"Reload", func() error { return s.Reload(&spec, nil, kernel.TLSCert{}) }},
			} {
				t.Run(clear.name, func(t *testing.T) {
					existing := assertAuthenticated(t)
					defer existing.Close()
					if err := clear.run(); err != nil {
						t.Fatal(err)
					}
					assertClosed(t, "after clear")
					var b [1]byte
					_ = existing.SetReadDeadline(time.Now().Add(time.Second))
					n, err := existing.Read(b[:])
					var timeout net.Error
					if n != 0 || err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
						t.Fatalf("established authenticated tunnel survived revocation: read %d, error %v", n, err)
					}
				})
				if t.Failed() {
					return
				}
				if _, _, err := s.UpdateUsers(users); err != nil {
					t.Fatal(err)
				}
				if s.box != instance {
					t.Fatal("restoring users replaced the sing-box instance")
				}
				assertAuthenticated(t).Close()
			}
		})
	}
}

// basicAuthValue encodes HTTP Basic credentials. F-N-15-19: the
// standard base64 alphabet is required — the URL-safe alphabet
// silently emits a different header for credential bytes that
// encode to '+' or '/'.
func basicAuthValue(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}

func connectAuthTestProxy(protocol, address, target, username, password string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if protocol == "socks" {
		var response socks5.Response
		response, err = socks.ClientHandshake5(conn, socks5.CommandConnect, singM.ParseSocksaddr(target), username, password)
		if err == nil && response.ReplyCode != socks5.ReplyCodeSuccess {
			err = fmt.Errorf("SOCKS CONNECT reply %d", response.ReplyCode)
		}
	} else {
		request := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if username != "" {
			request += "Proxy-Authorization: Basic " + basicAuthValue(username, password) + "\r\n"
		}
		if _, err = io.WriteString(conn, request+"\r\n"); err == nil {
			var response *http.Response
			response, err = http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			if err == nil && response.StatusCode != http.StatusOK {
				err = fmt.Errorf("HTTP CONNECT status %d", response.StatusCode)
			}
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func authTestEcho(conn net.Conn, payload string) error {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		return err
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if string(reply) != payload {
		return fmt.Errorf("echo got %q, want %q", reply, payload)
	}
	return nil
}
