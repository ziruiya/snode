package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/jitter"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

// WSEvent types
const (
	WSEventSyncConfig    = "sync.config"
	WSEventSyncUsers     = "sync.users"
	WSEventSyncUserDelta = "sync.user.delta"
	WSEventSyncDevices   = "sync.devices"   // panel → node: global device state
	WSEventSyncNodes     = "sync.nodes"     // panel → machine: node list changed
	WSEventReportDevices = "report.devices" // node → panel: report device snapshot
)

// WSEvent is a parsed data event delivered to the service layer.
type WSEvent struct {
	StateRevision *uint64
	BaseRevision  *uint64
	Session       uint64
	Type          string
	Config        *NodeConfig
	Users         []User
	DeltaAction   string // "add" or "remove" (only for sync.user.delta)
	DeltaUsers    []User // users affected by the delta

	// Device sync fields
	DeviceUsers map[int][]string // userID -> IPs (for sync.devices)
	NodeID      int

	// Machine node discovery fields (for sync.nodes)
	Nodes []MachineNode
}

// WSStatusChange notifies the service when WS connectivity changes.
type WSStatusChange struct {
	Connected bool
}

// wsMessage is the JSON envelope for all WS messages.
type wsMessage struct {
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp int64           `json:"timestamp,omitempty"`
}

// Payload structures for data events.
type syncConfigPayload struct {
	Config    NodeConfig `json:"config"`
	Timestamp int64      `json:"timestamp"`
	NodeID    int        `json:"node_id"`
}

type syncUsersPayload struct {
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

type syncUserDeltaPayload struct {
	Action    string `json:"action"`
	Users     []User `json:"users"`
	Timestamp int64  `json:"timestamp"`
	NodeID    int    `json:"node_id"`
}

// syncDevicesPayload carries global device state from panel.
type syncDevicesPayload struct {
	Users     map[int][]string `json:"users"`
	Timestamp int64            `json:"timestamp"`
	NodeID    int              `json:"node_id"`
}

// syncNodesPayload carries the updated node list for a machine.
type syncNodesPayload struct {
	Nodes []MachineNode `json:"nodes"`
}

// WSClientConfig holds WebSocket client tuning options.
type WSClientConfig struct {
	StatusInterval   time.Duration
	HandshakeTimeout time.Duration
	BackoffInitial   time.Duration
	BackoffMax       time.Duration
	MachineID        int
}

// WSClient connects to the panel's WebSocket server using native WebSocket.
// Authentication is done via query parameters (token + node_id) during the
// WebSocket handshake — no separate auth step needed.
var nextWSSession atomic.Uint64

type WSClient struct {
	sessionID uint64 // owned by the connection reader
	wsURL     string // base WS URL, e.g. ws://panel.example.com:8076
	token     string
	nodeID    int
	onEvent   func(WSEvent)
	onStatus  func(WSStatusChange)
	onPing    func() map[string]interface{}

	cfg WSClientConfig

	dispatcherMu sync.Mutex
	dispatcher   *wsEventDispatcher // non-nil only while serveConnection runs

	sessionMu       sync.Mutex
	session         chan wsMessage // non-nil only for a live session
	deviceSnapshots map[int]json.RawMessage
	deviceWake      chan struct{}

	// F-N-24-38/44: identity and freshness state bound by the
	// auth.success frame of the current connection.
	authMu        sync.Mutex
	authNodeIDs   map[int]bool // nil until auth.success validates
	authBound     bool         // binding enforced in machine mode only (see authorizedNode)
	lastRevision  map[string]uint64
	lastTimestamp map[string]int64

	connMu     sync.Mutex
	activeConn *websocket.Conn
}

// validateWSURL enforces TLS for the panel WebSocket URL (F-N-24-33).
// Plain ws is tolerated only for loopback targets; a remote ws:// panel
// would send the machine token and all user sync data (UUIDs, device
// IPs) in cleartext.
func validateWSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse ws url: %w", withoutRequestURL(err))
	}
	if u.Host == "" {
		return fmt.Errorf("parse ws url: missing host")
	}
	switch u.Scheme {
	case "wss":
		return nil
	case "ws":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("ws url must use wss: plain ws would expose the token and sync data in cleartext")
	default:
		return fmt.Errorf("ws url must use wss")
	}
}

// wsEventDispatcher delivers data events to onEvent from its own
// goroutine (F-N-24-40). The read goroutine only enqueues into an
// unbounded queue, so a blocked upper-layer callback can no longer stall
// the reader and deadlock connection teardown (serveConnection waits for
// the reader, and ctx cancellation closes the conn — neither could free
// a reader stuck inside onEvent). Event order is preserved. A callback
// that blocks forever still blocks delivery of later events, but the
// connection lifecycle (read, ping, write, close, reconnect) proceeds.
type wsEventDispatcher struct {
	onEvent func(WSEvent)
	mu      sync.Mutex
	queue   []WSEvent
	wake    chan struct{}
	closed  bool
}

func newWSEventDispatcher(onEvent func(WSEvent)) *wsEventDispatcher {
	return &wsEventDispatcher{onEvent: onEvent, wake: make(chan struct{}, 1)}
}

func (d *wsEventDispatcher) start() { go d.loop() }

func (d *wsEventDispatcher) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *wsEventDispatcher) push(event WSEvent) {
	if d.onEvent == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.queue = append(d.queue, event)
	d.mu.Unlock()
	d.signal()
}

func (d *wsEventDispatcher) close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.signal()
}

func (d *wsEventDispatcher) loop() {
	for {
		d.mu.Lock()
		if len(d.queue) == 0 {
			closed := d.closed
			d.mu.Unlock()
			if closed {
				return
			}
			<-d.wake
			continue
		}
		event := d.queue[0]
		d.queue = d.queue[1:]
		d.mu.Unlock()
		d.onEvent(event)
	}
}

// NewWSClient creates a new WebSocket client.
// wsURL is the base WebSocket URL (e.g. "ws://panel.example.com:8076").
// token and nodeID are used for authentication via query parameters.
func NewWSClient(wsURL string, token string, nodeID int, cfg WSClientConfig, onEvent func(WSEvent), onStatus func(WSStatusChange), onPing func() map[string]interface{}) *WSClient {
	// Apply defaults
	if cfg.StatusInterval == 0 {
		cfg.StatusInterval = 10 * time.Second
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 15 * time.Second
	}
	if cfg.BackoffInitial == 0 {
		cfg.BackoffInitial = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 60 * time.Second
	}
	return &WSClient{
		wsURL:           wsURL,
		token:           token,
		nodeID:          nodeID,
		cfg:             cfg,
		onEvent:         onEvent,
		onStatus:        onStatus,
		onPing:          onPing,
		deviceSnapshots: make(map[int]json.RawMessage),
		deviceWake:      make(chan struct{}, 1),
	}
}

func (w *WSClient) IsConnected() bool {
	return w.Session() != 0
}

// Session identifies the live connection, or is zero while disconnected.
func (w *WSClient) Session() uint64 {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session == nil {
		return 0
	}
	return w.sessionID
}

// enqueue reports whether the message was queued (F-N-24-46): a full
// write channel or a missing session is a visible drop, not a silent one.
func (w *WSClient) enqueue(msg wsMessage) bool {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if w.session == nil {
		return false
	}
	select {
	case w.session <- msg:
		return true
	default:
		nlog.Core().Warn("ws write channel full, skipping message")
		return false
	}
}

func (w *WSClient) notifyStatus(connected bool) {
	if w.onStatus != nil {
		w.onStatus(WSStatusChange{Connected: connected})
	}
}

// Run connects and reconnects until ctx is cancelled.
func (w *WSClient) Run(ctx context.Context) {
	backoff := w.cfg.BackoffInitial
	for {
		start := time.Now()
		err := w.connect(ctx)

		if err != nil && ctx.Err() == nil {
			nlog.Core().Warn("ws disconnected", "error", err)
		}

		select {
		case <-ctx.Done():
			return
		default:
		}

		// Reset backoff if the connection was up for a meaningful duration.
		if time.Since(start) > 2*time.Minute {
			backoff = w.cfg.BackoffInitial
		}

		// FP-N-18: full jitter (wait uniform in (0, cap]); once the
		// nominal cap is reached the cap is randomised (60s -> 45-75s).
		wait := jitter.BackoffDelay(backoff, w.cfg.BackoffMax)

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = jitter.NextBackoff(backoff, w.cfg.BackoffInitial, w.cfg.BackoffMax)
	}
}

func (w *WSClient) connect(ctx context.Context) error {
	if err := validateWSURL(w.wsURL); err != nil {
		w.notifyStatus(false)
		return err
	}
	u, err := url.Parse(w.wsURL)
	if err != nil {
		w.notifyStatus(false)
		return fmt.Errorf("parse ws url: %w", withoutRequestURL(err))
	}
	q := u.Query()
	// F-N-24-32: the token is NOT put in the dial URL any more — URLs
	// land in panel/proxy access logs and dial error contexts, and the
	// token stays valid long-term. It travels in the X-Machine-Token
	// header instead (panel AuthTransport header mapping); only the
	// non-secret machine_id / node_id stay in the query.
	if w.cfg.MachineID > 0 {
		q.Set("machine_id", strconv.Itoa(w.cfg.MachineID))
	} else {
		q.Set("node_id", strconv.Itoa(w.nodeID))
	}
	u.RawQuery = q.Encode()

	nlog.Core().Debug("ws connecting")

	dialer := websocket.Dialer{
		HandshakeTimeout: w.cfg.HandshakeTimeout,
	}
	dialHeader := httpua.Header()
	if w.token != "" {
		dialHeader.Set("X-Machine-Token", w.token)
	}
	conn, resp, err := dialer.DialContext(ctx, u.String(), dialHeader)
	if err != nil {
		w.notifyStatus(false)
		if resp != nil {
			defer resp.Body.Close()
			return fmt.Errorf("dial websocket (HTTP %d): %w", resp.StatusCode, withoutRequestURL(err))
		}
		return fmt.Errorf("dial: %w", withoutRequestURL(err))
	}
	return w.serveConnection(ctx, conn, max(90*time.Second, 3*w.cfg.StatusInterval))
}

func (w *WSClient) serveConnection(ctx context.Context, conn *websocket.Conn, readTimeout time.Duration) error {
	defer w.notifyStatus(false)
	defer conn.Close()
	w.setActiveConn(conn)
	defer w.setActiveConn(nil)
	stopCancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopCancel()
	if err := conn.SetReadDeadline(time.Now().Add(w.cfg.HandshakeTimeout)); err != nil {
		return fmt.Errorf("set auth read deadline: %w", err)
	}

	conn.SetReadLimit(10 << 20) // 10MB max message size

	// Read first message — expect auth.success or error
	var firstMsg wsMessage
	if err := conn.ReadJSON(&firstMsg); err != nil {
		return fmt.Errorf("read auth response: %w", safeWSReadError(err))
	}
	if err := w.validateAuthSuccess(firstMsg); err != nil {
		return err
	}
	// F-N-21-4 + H-18: validateAuthSuccess above now owns the
	// first-frame rule — only an auth.success whose data confirms
	// this node (or machine) identity establishes the session.
	refreshRead := func() error { return conn.SetReadDeadline(time.Now().Add(readTimeout)) }
	if err := refreshRead(); err != nil {
		return err
	}
	conn.SetPongHandler(func(string) error { return refreshRead() })

	// F-N-24-40: data events are delivered via a dispatcher goroutine,
	// never synchronously from the read goroutine.
	dispatcher := newWSEventDispatcher(w.onEvent)
	dispatcher.start()
	w.dispatcherMu.Lock()
	w.dispatcher = dispatcher
	w.dispatcherMu.Unlock()
	defer func() {
		w.dispatcherMu.Lock()
		w.dispatcher = nil
		w.dispatcherMu.Unlock()
		dispatcher.close()
	}()

	reportTicker := jitter.NewTicker(w.cfg.StatusInterval)
	defer reportTicker.Stop()

	writeCh := make(chan wsMessage, 16)
	w.sessionMu.Lock()
	w.session = writeCh
	w.sessionID = nextWSSession.Add(1)
	clear(w.deviceSnapshots)
	w.sessionMu.Unlock()
	w.notifyStatus(true)
	w.handleMessage(firstMsg)

	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var msg wsMessage
			if err := conn.ReadJSON(&msg); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if err := refreshRead(); err != nil {
				errCh <- err
				return
			}
			w.handleMessage(msg)
			if msg.Event == "ping" {
				select {
				case writeCh <- wsMessage{Event: "pong"}:
				default:
					nlog.Core().Warn("ws write channel full, skipping pong")
				}
			}
		}
	}()

	defer func() {
		w.sessionMu.Lock()
		w.session = nil
		w.sessionMu.Unlock()
		conn.Close()
		<-done
	}()

	// This cursor belongs to this connection and advances only after WriteJSON.
	sentDevices := make(map[int]json.RawMessage)
	for {
		select {
		case <-ctx.Done():
			return nil

		case err := <-errCh:
			return fmt.Errorf("read: %w", safeWSReadError(err))

		case <-reportTicker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
				return fmt.Errorf("ping: %w", err)
			}
			// Send periodic node.status via WebSocket
			if w.onPing != nil {
				msg := wsMessage{Event: "node.status"}
				if stats := w.onPing(); stats != nil {
					data, _ := json.Marshal(stats)
					msg.Data = data
					msg.Timestamp = time.Now().Unix()
				}
				select {
				case writeCh <- msg:
				default:
					nlog.Core().Warn("ws write channel full, skipping status push (network slow?)")
				}
			}

		case <-w.deviceWake:
			if err := w.writeDeviceSnapshots(sentDevices, func(msg wsMessage) error {
				conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				return conn.WriteJSON(msg)
			}); err != nil {
				return fmt.Errorf("write device snapshot: %w", err)
			}

		case msg := <-writeCh:
			// Perform the actual network write asynchronously in this loop.
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteJSON(msg); err != nil {
				return fmt.Errorf("write: %w", err)
			}
		}
	}
}

func (w *WSClient) setAuthNodeIDs(ids map[int]bool) {
	w.authMu.Lock()
	defer w.authMu.Unlock()
	w.authNodeIDs = ids
	w.authBound = w.cfg.MachineID > 0
	w.lastRevision = make(map[string]uint64)
	w.lastTimestamp = make(map[string]int64)
}

// authorizedNode reports whether nodeID belongs to the identity the
// auth.success frame authenticated (F-N-24-38). The binding is
// enforced in machine mode, where one connection serves many nodes
// and the auth.success node_ids set is the routing authority: an
// event addressed outside that set is panel cross-talk. In
// single-node mode the payload node_id is a routing tag consumed by
// the service layer (the pinned NODE-010 fixture delivers a
// node_id=7 payload on a node-1 connection), so it is not bound here.
// Before authentication (or in direct-call tests) everything passes.
func (w *WSClient) authorizedNode(nodeID int) bool {
	w.authMu.Lock()
	defer w.authMu.Unlock()
	if !w.authBound || w.authNodeIDs == nil {
		return true
	}
	return w.authNodeIDs[nodeID]
}

// acceptFreshness drops replayed/stale data events (F-N-24-44): a
// state revision older than the last accepted one for the same event
// type, or a payload timestamp older than the last accepted one, is
// rejected. Equal values are accepted (idempotent redelivery).
func (w *WSClient) acceptFreshness(eventType string, stateRevision *uint64, payloadTimestamp int64) bool {
	w.authMu.Lock()
	defer w.authMu.Unlock()
	if w.lastRevision == nil {
		w.lastRevision = make(map[string]uint64)
		w.lastTimestamp = make(map[string]int64)
	}
	if stateRevision != nil {
		if last, ok := w.lastRevision[eventType]; ok && *stateRevision < last {
			return false
		}
		w.lastRevision[eventType] = *stateRevision
	}
	if payloadTimestamp > 0 {
		if last, ok := w.lastTimestamp[eventType]; ok && payloadTimestamp < last {
			return false
		}
		w.lastTimestamp[eventType] = payloadTimestamp
	}
	return true
}

func (w *WSClient) setActiveConn(conn *websocket.Conn) {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	w.activeConn = conn
}

func (w *WSClient) getActiveConn() *websocket.Conn {
	w.connMu.Lock()
	defer w.connMu.Unlock()
	return w.activeConn
}

func (w *WSClient) validateAuthSuccess(msg wsMessage) error {
	if msg.Event != "auth.success" {
		if msg.Event == "error" {
			return fmt.Errorf("panel rejected websocket authentication")
		}
		return fmt.Errorf("panel did not confirm websocket authentication (first event %q)", msg.Event)
	}

	var data map[string]json.RawMessage
	if err := json.Unmarshal(msg.Data, &data); err != nil || data == nil {
		return fmt.Errorf("invalid websocket auth.success data")
	}

	// F-N-24-39: identity fields must be strict JSON integers.
	// Comparing via float64 let negative/fractional values through
	// in the machine branch and loses precision for large ids; a
	// fractional or exponent form is not a node identity.
	decodeInt := func(raw json.RawMessage) (int64, error) {
		var value any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil {
			return 0, err
		}
		number, ok := value.(json.Number)
		if !ok {
			return 0, fmt.Errorf("not a JSON number")
		}
		return strconv.ParseInt(number.String(), 10, 64)
	}
	readInt := func(field string) (int64, error) {
		raw, ok := data[field]
		if !ok {
			return 0, fmt.Errorf("missing %s", field)
		}
		return decodeInt(raw)
	}

	if w.cfg.MachineID > 0 {
		machineID, err := readInt("machine_id")
		if err != nil || machineID != int64(w.cfg.MachineID) {
			return fmt.Errorf("invalid websocket auth.success machine_id")
		}
		rawNodeIDs, ok := data["node_ids"]
		trimmedNodeIDs := bytes.TrimSpace(rawNodeIDs)
		if !ok || len(trimmedNodeIDs) == 0 || trimmedNodeIDs[0] != '[' {
			return fmt.Errorf("invalid websocket auth.success node_ids")
		}
		var nodeIDs []json.RawMessage
		if err := json.Unmarshal(rawNodeIDs, &nodeIDs); err != nil {
			return fmt.Errorf("invalid websocket auth.success node_ids")
		}
		set := make(map[int]bool, len(nodeIDs))
		for _, rawNodeID := range nodeIDs {
			id, err := decodeInt(rawNodeID)
			if err != nil || id <= 0 {
				return fmt.Errorf("invalid websocket auth.success node_ids")
			}
			set[int(id)] = true
		}
		w.setAuthNodeIDs(set)
		return nil
	}

	nodeID, err := readInt("node_id")
	if err != nil || nodeID <= 0 || nodeID != int64(w.nodeID) {
		return fmt.Errorf("invalid websocket auth.success node_id")
	}
	w.setAuthNodeIDs(map[int]bool{int(nodeID): true})
	return nil
}

func safeWSReadError(err error) error {
	if e, ok := err.(*websocket.CloseError); ok {
		return &websocket.CloseError{Code: e.Code}
	}
	return err
}

func (w *WSClient) handleMessage(msg wsMessage) {
	switch msg.Event {
	case "ping":
		// Server ping — handled by the pong timer reset above
		nlog.Core().Debug("ws received ping")

	case "auth.success":
		nlog.Core().Debug("ws auth confirmed")

	case "error":
		// F-N-24-43: a panel error frame after authentication (auth
		// expiry, protocol error) must drop the connection so Run
		// reconnects, instead of idling until the read deadline
		// while the status surface still reports connected.
		nlog.Core().Warn("ws panel error event, closing connection to force reconnect")
		if conn := w.getActiveConn(); conn != nil {
			conn.Close()
		}

	case WSEventSyncConfig:
		w.handleDataEvent(msg)

	case WSEventSyncUsers:
		w.handleDataEvent(msg)

	case WSEventSyncUserDelta:
		w.handleDataEvent(msg)

	case WSEventSyncDevices:
		w.handleDataEvent(msg)

	case WSEventSyncNodes:
		w.handleDataEvent(msg)

	default:
		nlog.Core().Debug("ws unknown event")
	}
}

func (w *WSClient) handleDataEvent(msg wsMessage) {
	var event WSEvent
	event.Type = msg.Event
	event.Session = w.sessionID
	// F-N-24-47: the payload Timestamp fields are decoded and used —
	// they feed the freshness check below (F-N-24-44).
	var payloadTimestamp int64
	if msg.Event == WSEventSyncConfig || msg.Event == WSEventSyncUsers || msg.Event == WSEventSyncUserDelta {
		var revision struct {
			StateRevision *uint64 `json:"state_revision"`
			BaseRevision  *uint64 `json:"base_revision"`
		}
		if err := json.Unmarshal(msg.Data, &revision); err != nil {
			nlog.Core().Warn("ws: cannot decode state revision", "error", err)
			return
		}
		event.StateRevision = revision.StateRevision
		event.BaseRevision = revision.BaseRevision
	}

	// Helper to unmarshal and decode with weak Typing
	decodeData := func(data []byte, target interface{}) error {
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return err
		}
		if err := decodeWeakRaw(raw, target); err != nil {
			return fmt.Errorf("invalid payload field types (%T)", err)
		}
		return nil
	}

	switch msg.Event {
	case WSEventSyncConfig:
		nlog.Core().Debug("ws sync config event received")
		var p syncConfigPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode config payload", "error", err)
			return
		}
		if p.Config.Protocol == "" {
			nlog.Core().Warn("ws: config payload missing protocol")
			return
		}
		event.Config = &p.Config
		payloadTimestamp = p.Timestamp
		if p.NodeID > 0 {
			event.NodeID = p.NodeID
		} else if p.Config.NodeID > 0 {
			event.NodeID = p.Config.NodeID
		}

	case WSEventSyncUsers:
		nlog.Core().Debug("ws sync users event received")
		// NODE-010: an explicit "users": [] is a valid full snapshot —
		// it means nobody is authorized any more and the local set
		// must be cleared. Only a MISSING (or null) users field is a
		// malformed payload. The old len==0 check dropped the empty
		// snapshot, so while WS stayed connected (suppressing REST
		// reconciliation) previously loaded credentials kept working
		// indefinitely.
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(msg.Data, &probe); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		rawUsers, present := probe["users"]
		if !present || string(rawUsers) == "null" {
			nlog.Core().Warn("ws: users payload missing users field")
			return
		}
		var p syncUsersPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode users payload", "error", err)
			return
		}
		if p.Users == nil {
			p.Users = []User{}
		}
		event.Users = p.Users
		event.NodeID = p.NodeID
		payloadTimestamp = p.Timestamp

	case WSEventSyncUserDelta:
		nlog.Core().Debug("ws sync user delta event received")
		var p syncUserDeltaPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode user delta payload", "error", err)
			return
		}
		if p.Action == "" {
			nlog.Core().Warn("ws: user delta payload missing action")
			return
		}
		// F-N-24-35: the protocol defines exactly two delta actions.
		// Anything else (typos, future panel actions this build does
		// not understand) must be refused locally instead of being
		// handed upstairs, where an unknown action could be applied
		// as an add or a remove by mistake.
		if p.Action != "add" && p.Action != "remove" {
			nlog.Core().Warn("ws: user delta payload has unknown action", "action", p.Action)
			return
		}
		if len(p.Users) == 0 {
			nlog.Core().Warn("ws: user delta payload has no users")
			return
		}
		event.DeltaAction = p.Action
		event.DeltaUsers = p.Users
		event.NodeID = p.NodeID
		payloadTimestamp = p.Timestamp

	case WSEventSyncDevices:
		nlog.Core().Debug("ws sync devices event received")
		// F-N-24-36: mirror the sync.users presence rule (NODE-010). An
		// explicit "users": {} is a valid full snapshot (nobody has
		// devices); a MISSING or null users field is a malformed
		// payload and must not be delivered as DeviceUsers=nil, which
		// upstairs is indistinguishable from "clear all device state".
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(msg.Data, &probe); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		rawUsers, present := probe["users"]
		if !present || string(rawUsers) == "null" {
			nlog.Core().Warn("ws: devices payload missing users field")
			return
		}
		var p syncDevicesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode devices payload", "error", err)
			return
		}
		if p.Users == nil {
			p.Users = map[int][]string{}
		}
		event.DeviceUsers = p.Users
		event.NodeID = p.NodeID
		payloadTimestamp = p.Timestamp

	case WSEventSyncNodes:
		nlog.Core().Info("ws sync nodes event received (machine node list changed)")
		// F-N-24-37: same NODE-010 presence rule as sync.users — an
		// explicit "nodes": [] is a valid empty snapshot; a missing
		// or null nodes field is malformed and must not be delivered
		// as an empty list (the service would tear down all nodes).
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(msg.Data, &probe); err != nil {
			nlog.Core().Warn("ws: cannot decode nodes payload", "error", err)
			return
		}
		rawNodes, present := probe["nodes"]
		if !present || string(rawNodes) == "null" {
			nlog.Core().Warn("ws: nodes payload missing nodes field")
			return
		}
		var p syncNodesPayload
		if err := decodeData(msg.Data, &p); err != nil {
			nlog.Core().Warn("ws: cannot decode nodes payload", "error", err)
			return
		}
		if p.Nodes == nil {
			p.Nodes = []MachineNode{}
		}
		event.Nodes = p.Nodes
	}

	// F-N-24-38: data events are bound to the authenticated identity;
	// a payload addressed to a node this connection did not
	// authenticate for is panel cross-talk and is dropped.
	if event.NodeID > 0 && !w.authorizedNode(event.NodeID) {
		nlog.Core().Warn("ws: data event for unauthenticated node, dropping", "event", msg.Event, "node_id", event.NodeID)
		return
	}
	// F-N-24-44: replayed or stale revisions/timestamps are dropped.
	if !w.acceptFreshness(msg.Event, event.StateRevision, payloadTimestamp) {
		nlog.Core().Warn("ws: stale or replayed data event, dropping", "event", msg.Event)
		return
	}
	// F-N-24-34: onEvent may be nil (unlike onStatus/onPing it had no
	// guard); the first data event then panicked the connection
	// goroutine. Drop the event with a warning instead.
	if w.onEvent == nil {
		nlog.Core().Warn("ws: data event dropped, no onEvent handler registered", "event", msg.Event)
		return
	}
	w.dispatcherMu.Lock()
	dispatcher := w.dispatcher
	w.dispatcherMu.Unlock()
	if dispatcher != nil {
		dispatcher.push(event)
		return
	}
	w.onEvent(event)
}

// SendDeviceReport sends local device snapshot to panel via WS.
// The result reports whether a live session exists to deliver it
// (F-N-24-42); snapshots are still stored while offline and replayed
// on reconnect, but the caller can now see the not-yet-delivered state.
func (w *WSClient) SendDeviceReport(devices map[int][]string) bool {
	return w.SendDeviceReportForNode(0, devices)
}

// SendDeviceReportForNode sends a device report tagged with a specific node_id.
// nodeID == 0 omits the field (legacy single-node mode).
func (w *WSClient) SendDeviceReportForNode(nodeID int, devices map[int][]string) bool {
	return w.SendDeviceReportForSession(nodeID, devices, 0)
}

// SendDeviceReportForSession queues a snapshot only for the connection sampled by the caller.
// It returns false when an explicit session no longer matches, or when
// no live session exists (snapshot stored for reconnect replay only).
func (w *WSClient) SendDeviceReportForSession(nodeID int, devices map[int][]string, session uint64) bool {
	if devices == nil {
		devices = map[int][]string{}
	}
	payload := map[string]interface{}{"alive_complete": true}
	if nodeID > 0 {
		payload["node_id"] = nodeID
		payload["devices"] = devices
	} else {
		for uid, ips := range devices {
			payload[strconv.Itoa(uid)] = ips
		}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	if session != 0 && (w.session == nil || w.sessionID != session) {
		return false
	}
	if !bytes.Equal(w.deviceSnapshots[nodeID], data) {
		w.deviceSnapshots[nodeID] = data
		w.wakeDevicesLocked()
	}
	return w.session != nil
}

func (w *WSClient) ForgetDeviceReportForNode(nodeID int) {
	w.sessionMu.Lock()
	defer w.sessionMu.Unlock()
	delete(w.deviceSnapshots, nodeID)
	w.wakeDevicesLocked()
}

func (w *WSClient) wakeDevicesLocked() {
	select {
	case w.deviceWake <- struct{}{}:
	default:
	}
}

func (w *WSClient) writeDeviceSnapshots(sent map[int]json.RawMessage, write func(wsMessage) error) error {
	w.sessionMu.Lock()
	for nodeID := range sent {
		if _, exists := w.deviceSnapshots[nodeID]; !exists {
			delete(sent, nodeID)
		}
	}
	pending := make(map[int]json.RawMessage)
	for nodeID, data := range w.deviceSnapshots {
		if !bytes.Equal(sent[nodeID], data) {
			pending[nodeID] = data
		}
	}
	w.sessionMu.Unlock()
	for nodeID, data := range pending {
		if err := write(wsMessage{Event: WSEventReportDevices, Data: data, Timestamp: time.Now().Unix()}); err != nil {
			return err
		}
		sent[nodeID] = data
	}
	return nil
}

// SendNodeStatus sends a node.status event with the given node_id (machine mode).
// F-N-24-41: the caller's map is never mutated (the node_id tag goes
// into a copy), a marshal failure is reported instead of silently
// sending an empty event, and the result reports whether the event
// was actually queued (F-N-24-46).
func (w *WSClient) SendNodeStatus(nodeID int, stats map[string]interface{}) bool {
	if !w.IsConnected() || stats == nil {
		return false
	}
	cp := make(map[string]interface{}, len(stats)+1)
	for k, v := range stats {
		cp[k] = v
	}
	if nodeID > 0 {
		cp["node_id"] = nodeID
	}
	data, err := json.Marshal(cp)
	if err != nil {
		nlog.Core().Warn("ws: cannot marshal node status, dropping", "error", err)
		return false
	}
	msg := wsMessage{
		Event:     "node.status",
		Data:      data,
		Timestamp: time.Now().Unix(),
	}
	return w.enqueue(msg)
}

// SendRaw sends a raw message to the panel via WebSocket and reports
// whether it was queued (F-N-24-46).
func (w *WSClient) SendRaw(event string, data json.RawMessage) bool {
	if !w.IsConnected() {
		return false
	}

	msg := wsMessage{
		Event:     event,
		Data:      data,
		Timestamp: time.Now().Unix(),
	}

	return w.enqueue(msg)
}
