package health

import (
	"crypto/tls"
	"net"
	"strconv"
	"time"
)

// listenCheck performs a loopback protocol-level check. For TLS inbounds
// the check is a real TLS handshake, not a bare TCP connect. For UDP-based
// inbounds the UDP dimension is probed separately and stays nil
// (indeterminate) unless an ICMP-level refusal proves it down: a silent
// UDP service is indistinguishable from a healthy one without a protocol
// peer, and H0 never fabricates the value.
func listenCheck(inst InstanceInfo) *ListenCheck {
	out := &ListenCheck{}
	d := net.Dialer{Timeout: 2 * time.Second}
	if inst.TLS {
		conn, err := tls.DialWithDialer(&d, "tcp", inst.ListenAddr, &tls.Config{
			// FROZEN (F-N-12-16): InsecureSkipVerify is deliberate here.
			// This is a loopback liveness handshake only: the agent has no
			// trust anchor for its own inbound cert (self-managed per-node
			// certs), and identity is checked by real clients on the
			// external path. A local process squatting the port can fake
			// THIS signal, but Alive is one report dimension among several
			// and never gates the data plane (H0 is report-only).
			InsecureSkipVerify: true, // loopback liveness only; identity is checked by real clients
			MinVersion:         tls.VersionTLS12,
		})
		ok := err == nil
		if ok {
			_ = conn.Close()
		}
		out.TCPOk = &ok
	} else if !inst.UDP {
		conn, err := d.Dial("tcp", inst.ListenAddr)
		ok := err == nil
		if ok {
			_ = conn.Close()
		}
		out.TCPOk = &ok
	}
	if inst.UDP {
		out.UDPOk = udpLoopback(inst.ListenAddr)
	}
	return out
}

// FROZEN (F-N-12-17): the probe payload is a single 0x00 byte by design.
// It is the minimal datagram that elicits an ICMP port-unreachable from
// an unbound port while giving a listening UDP service nothing parseable
// to act on; a larger or randomised payload would be fed to real UDP
// protocol parsers (QUIC/Hysteria) for no liveness benefit. The constant
// shape being recognisable to a passive observer is accepted.
//
// udpLoopback sends one datagram and reports false only on a definitive
// ICMP port-unreachable (connection refused on a connected UDP socket);
// silence is indeterminate (nil).
func udpLoopback(addr string) *bool {
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		f := false
		return &f
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte{0}); err != nil {
		f := false
		return &f
	}
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err != nil {
		if ne, ok := err.(net.Error); ok && !ne.Timeout() {
			f := false
			return &f
		}
		return nil // silence: indeterminate
	}
	t := true
	return &t
}

// probeLeg probes the landing target of one relay rule: TCP connect plus,
// for TLS targets, nothing more in H0 (the panel-side protocol handshake
// via probes covers protocol truth). RTT is measured on the connect.
func probeLeg(leg LegTarget) *LegCheck {
	out := &LegCheck{TargetPort: leg.TargetPort, ExpectedPort: leg.ExpectedPort}
	addr := net.JoinHostPort(leg.TargetHost, strconv.Itoa(leg.TargetPort))
	start := time.Now()
	out.ProbeKind = "tcp_connect"
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		out.OK = false
		return out
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	out.OK = true
	out.RTTMs = &ms
	return out
}

// intStr formats an int for composite map keys (kept for the
// R2-P2-021 leg-dedup key in health.go and its tests; R2-P3-023
// removed it as unused in its own tree, the merged tree still
// has callers).
func intStr(i int) string {
	return strconv.Itoa(i)
}
