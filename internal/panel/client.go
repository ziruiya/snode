package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/ziruiya/xboard-node/internal/config"
	"github.com/ziruiya/xboard-node/internal/httpua"
	"github.com/ziruiya/xboard-node/internal/nlog"
)

var (
	trafficMapPool = sync.Pool{New: func() interface{} { return make(map[string][2]int64) }}
	aliveMapPool   = sync.Pool{New: func() interface{} { return make(map[string][]string) }}
	onlineMapPool  = sync.Pool{New: func() interface{} { return make(map[string]int) }}
)

// maxPanelResponseBytes caps every panel HTTP response body decoded by
// this client (F-N-24-03). The WS side already caps messages at 10MB and
// the relay traffic receipt at 1MB; the plain HTTP surface was unbounded,
// so a compromised panel or a MITM could exhaust node memory with one
// oversized response.
const maxPanelResponseBytes = 10 << 20

// isLoopbackHost reports whether host is localhost or a loopback IP.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validatePanelBaseURL enforces TLS for the panel base URL (F-N-24-02).
// Plain http is tolerated only for loopback targets (local tests /
// same-host panels); a remote http panel would send the machine token
// and all user/traffic data in cleartext.
func validatePanelBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid panel url: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid panel url: missing host")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("panel url must use https: plain http would expose the token and panel data in cleartext")
	default:
		return fmt.Errorf("panel url must use https")
	}
}

// decodeLimitedBody reads at most maxPanelResponseBytes from body and
// unmarshals the result into out (F-N-24-03).
func decodeLimitedBody(body io.Reader, out interface{}) error {
	raw, err := io.ReadAll(io.LimitReader(body, maxPanelResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxPanelResponseBytes {
		return fmt.Errorf("panel response exceeds %d bytes", maxPanelResponseBytes)
	}
	return json.Unmarshal(raw, out)
}

// Client communicates with the panel API.
// When machineID > 0 the client uses machine-level authentication
// (machine_id + token) instead of the legacy (token + node_type) scheme.
type Client struct {
	baseURL    string
	token      string
	nodeID     int
	nodeType   string
	machineID  int
	httpClient *http.Client

	etagMu     sync.Mutex
	configETag string
	userETag   string

	apiSuccess atomic.Uint64
	apiFailure atomic.Uint64
}

// NewClient creates a new panel API client.
func NewClient(cfg config.PanelConfig) *Client {
	return &Client{
		baseURL:   strings.TrimRight(cfg.URL, "/"),
		token:     cfg.Token,
		nodeID:    cfg.NodeID,
		nodeType:  cfg.NodeType,
		machineID: cfg.MachineID,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// ForNode returns a new client bound to a specific node_id, sharing the
// same base URL, auth and HTTP transport. ETags and metric counters start fresh.
func (c *Client) ForNode(nodeID int) *Client {
	return &Client{
		baseURL:    c.baseURL,
		token:      c.token,
		nodeID:     nodeID,
		nodeType:   c.nodeType,
		machineID:  c.machineID,
		httpClient: c.httpClient,
	}
}

// ResetConfigETag clears the cached config ETag so the next GetConfig call
// returns a full response instead of 304. Used by machine mode after a
// pre-fetch to probe the transport type.
func (c *Client) ResetConfigETag() {
	c.etagMu.Lock()
	defer c.etagMu.Unlock()
	c.configETag = ""
}

// Handshake calls the new v2 API to get WS config + initial data in one shot.
func (c *Client) Handshake() (*HandshakeResponse, error) {
	return c.HandshakeContext(context.Background())
}

func (c *Client) HandshakeContext(ctx context.Context) (*HandshakeResponse, error) {
	resp, err := c.doRequestContext(ctx, "POST", "/api/v2/server/handshake", nil, "")
	if err != nil {
		return nil, fmt.Errorf("handshake: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("handshake status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var hs HandshakeResponse
	if err := decodeLimitedBody(resp.Body, &hs); err != nil {
		return nil, fmt.Errorf("decode handshake: %w", err)
	}
	return &hs, nil
}

// Report sends consolidated traffic + alive + status data to the panel.
// The optional metrics map allows the node to submit richer telemetry
// (active connections, per-core CPU, GC stats, limiter hits, etc.)
// without changing the core schema of status.
// TrafficBatchMeta mirrors controlplane.TrafficBatchMeta (kept local
// to avoid an import cycle).
type TrafficBatchMeta struct {
	BatchID       string
	CollectedFrom int64
	CollectedTo   int64
}

func (c *Client) Report(traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64,
	metrics map[string]interface{},
	batch *TrafficBatchMeta,
) error {
	if alive == nil {
		alive = map[int][]string{}
	}
	return c.ReportContext(context.Background(), traffic, alive, online, cpu, mem, swap, disk, metrics, batch)
}

// ReportContext accepts nil alive when the kernel cannot provide a complete device snapshot.
func (c *Client) ReportContext(ctx context.Context, traffic map[int][2]int64, alive map[int][]string, online map[int]int,
	cpu float64, mem, swap, disk [2]uint64, metrics map[string]interface{}, batch *TrafficBatchMeta,
) error {
	payload := make(map[string]interface{})

	// SB-TA-001/002/004: batch envelope. Panels that predate the
	// protocol ignore this field and dedup the traffic map by content
	// hash exactly as before.
	if batch != nil && len(traffic) > 0 {
		payload["traffic_batch"] = map[string]interface{}{
			"batch_id":       batch.BatchID,
			"collected_from": batch.CollectedFrom,
			"collected_to":   batch.CollectedTo,
		}
	}

	if len(traffic) > 0 {
		t := trafficMapPool.Get().(map[string][2]int64)
		for uid, d := range traffic {
			t[strconv.Itoa(uid)] = d
		}
		payload["traffic"] = t
		defer func() {
			for k := range t {
				delete(t, k)
			}
			trafficMapPool.Put(t)
		}()
	}

	if alive != nil {
		payload["alive_complete"] = true
		a := aliveMapPool.Get().(map[string][]string)
		for uid, ips := range alive {
			a[strconv.Itoa(uid)] = ips
		}
		payload["alive"] = a
		defer func() {
			for k := range a {
				delete(a, k)
			}
			aliveMapPool.Put(a)
		}()
	}

	if len(online) > 0 {
		o := onlineMapPool.Get().(map[string]int)
		for uid, count := range online {
			o[strconv.Itoa(uid)] = count
		}
		payload["online"] = o
		defer func() {
			for k := range o {
				delete(o, k)
			}
			onlineMapPool.Put(o)
		}()
	}

	status := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	payload["status"] = status

	if len(metrics) > 0 {
		payload["metrics"] = metrics
	}

	return c.postJSONContext(ctx, "/api/v2/server/report", payload)
}

// decodeWeakRaw decodes an interface (from JSON map) into a struct using weak type conversion.
func decodeWeakRaw(input map[string]interface{}, output interface{}) error {
	config := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           output,
		WeaklyTypedInput: true,
		TagName:          "json",
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			func(f, t reflect.Type, v interface{}) (interface{}, error) {
				// Handle []interface{} -> StringOrArray
				if t == reflect.TypeOf(StringOrArray("")) && f.Kind() == reflect.Slice {
					arr, _ := v.([]interface{})
					var strs []string
					for _, x := range arr {
						if s, ok := x.(string); ok {
							strs = append(strs, s)
						}
					}
					return StringOrArray(strings.Join(strs, "\n")), nil
				}
				return v, nil
			},
			mapstructure.StringToSliceHookFunc(","),
		),
	}
	decoder, err := mapstructure.NewDecoder(config)
	if err != nil {
		// F-N-24-05: discarding this error left decoder nil and turned a
		// malformed panel config into a nil-pointer panic in Decode.
		return fmt.Errorf("mapstructure decoder: %w", err)
	}
	if decoder == nil {
		return fmt.Errorf("mapstructure decoder: nil decoder")
	}
	return decoder.Decode(input)
}

// configPath returns the API path for config fetching.
// Machine mode uses the v2 endpoint; legacy mode uses the v1 UniProxy endpoint.
func (c *Client) configPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/config"
	}
	return "/api/v1/server/UniProxy/config"
}

// userPath returns the API path for user fetching.
func (c *Client) userPath() string {
	if c.machineID > 0 {
		return "/api/v2/server/user"
	}
	return "/api/v1/server/UniProxy/user"
}

// GetConfig fetches node configuration. Returns nil if not modified (304).
// If provided, stage receives the response validator for later commit.
func (c *Client) GetConfig(stage ...*string) (*NodeConfig, error) {
	return c.FetchConfig(false, stage...)
}

func (c *Client) GetConfigContext(ctx context.Context, stage ...*string) (*NodeConfig, error) {
	return c.FetchConfigContext(ctx, false, stage...)
}

func (c *Client) FetchConfigContext(ctx context.Context, full bool, stage ...*string) (*NodeConfig, error) {
	return c.fetchConfig(ctx, full, stage...)
}

// FetchConfig can bypass the committed validator for an unconditional request.
func (c *Client) FetchConfig(full bool, stage ...*string) (*NodeConfig, error) {
	return c.fetchConfig(context.Background(), full, stage...)
}

func (c *Client) fetchConfig(ctx context.Context, full bool, stage ...*string) (*NodeConfig, error) {
	var etag string
	if !full {
		c.etagMu.Lock()
		etag = c.configETag
		c.etagMu.Unlock()
	}
	resp, err := c.doRequestContext(ctx, "GET", c.configPath(), nil, etag)
	if err != nil {
		return nil, fmt.Errorf("get config: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var body json.RawMessage
	if err := decodeLimitedBody(resp.Body, &body); err != nil {
		return nil, fmt.Errorf("decode raw config: %w", err)
	}

	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var revision struct {
		StateRevision *uint64 `json:"state_revision"`
	}
	if err := json.Unmarshal(body, &revision); err != nil {
		return nil, fmt.Errorf("decode config revision: %w", err)
	}

	var cfg NodeConfig
	// Use mapstructure for weak type conversion (string -> int, bool -> string, etc.)
	if err := decodeWeakRaw(raw, &cfg); err != nil {
		return nil, fmt.Errorf("weak decode config: invalid field types (%T)", err)
	}

	// Basic validation
	if cfg.Protocol == "" {
		return nil, fmt.Errorf("invalid config: missing protocol")
	}

	if len(stage) > 0 {
		*stage[0] = resp.Header.Get("ETag")
	}
	cfg.StateRevision = revision.StateRevision
	return &cfg, nil
}

// GetUsers fetches available users. Returns nil if not modified (304).
// If provided, stage receives the response validator for later commit.
func (c *Client) GetUsers(stage ...*string) ([]User, error) {
	return c.GetUsersWithRevision(nil, stage...)
}

func (c *Client) GetUsersWithRevision(revision **uint64, stage ...*string) ([]User, error) {
	return c.FetchUsers(false, revision, stage...)
}

func (c *Client) GetUsersWithRevisionContext(ctx context.Context, revision **uint64, stage ...*string) ([]User, error) {
	return c.FetchUsersContext(ctx, false, revision, stage...)
}

func (c *Client) FetchUsersContext(ctx context.Context, full bool, revision **uint64, stage ...*string) ([]User, error) {
	return c.fetchUsers(ctx, full, revision, stage...)
}

// FetchUsers can bypass the committed validator for an unconditional request.
func (c *Client) FetchUsers(full bool, revision **uint64, stage ...*string) ([]User, error) {
	return c.fetchUsers(context.Background(), full, revision, stage...)
}

func (c *Client) fetchUsers(ctx context.Context, full bool, revision **uint64, stage ...*string) ([]User, error) {
	var etag string
	if !full {
		c.etagMu.Lock()
		etag = c.userETag
		c.etagMu.Unlock()
	}
	resp, err := c.doRequestContext(ctx, "GET", c.userPath(), nil, etag)
	if err != nil {
		return nil, fmt.Errorf("get users: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotModified {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var usersResp UsersResponse
	if err := decodeLimitedBody(resp.Body, &usersResp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	if usersResp.Users == nil {
		return nil, fmt.Errorf("missing users array")
	}
	if len(stage) > 0 {
		*stage[0] = resp.Header.Get("ETag")
	}
	if revision != nil {
		*revision = usersResp.StateRevision
	}
	return usersResp.Users, nil
}

// PushTraffic submits per-user traffic data
func (c *Client) PushTraffic(data map[int][2]int64) error {
	if len(data) == 0 {
		return nil
	}
	payload := make(map[string]interface{}, len(data))
	for uid, traffic := range data {
		payload[strconv.Itoa(uid)] = traffic
	}
	return c.postJSON("/api/v1/server/UniProxy/push", payload)
}

// PushAlive submits online user IPs
func (c *Client) PushAlive(data map[int][]string) error {
	payload := make(map[string]interface{}, len(data)+1)
	payload["alive_complete"] = true
	for uid, ips := range data {
		payload[strconv.Itoa(uid)] = ips
	}
	return c.postJSON("/api/v1/server/UniProxy/alive", payload)
}

// PushStatus submits system status to the panel
func (c *Client) PushStatus(cpu float64, mem, swap, disk [2]uint64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	return c.postJSON("/api/v1/server/UniProxy/status", payload)
}

// CommitETags records the validators for successfully applied resources.
func (c *Client) CommitETags(config, users *string) {
	c.etagMu.Lock()
	defer c.etagMu.Unlock()
	if config != nil {
		c.configETag = *config
	}
	if users != nil {
		c.userETag = *users
	}
}

// ResetETags clears cached ETags, forcing full responses.
func (c *Client) ResetETags() {
	c.etagMu.Lock()
	defer c.etagMu.Unlock()
	c.configETag = ""
	c.userETag = ""
}

// GetMachineNodes fetches the list of active nodes bound to this machine.
func (c *Client) GetMachineNodes() (*MachineNodesResponse, error) {
	resp, err := c.doRequest("POST", "/api/v2/server/machine/nodes", nil, "")
	if err != nil {
		return nil, fmt.Errorf("get machine nodes: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("machine nodes status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var out MachineNodesResponse
	if err := decodeLimitedBody(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("decode machine nodes: %w", err)
	}
	return &out, nil
}

// ReportMachineStatus sends machine-level load metrics to the panel.
// netIn/netOut are bytes/sec; negative values mean "unavailable" (first sample).
func (c *Client) ReportMachineStatus(cpu float64, mem, swap, disk [2]uint64, netIn, netOut float64) error {
	payload := map[string]interface{}{
		"cpu":  cpu,
		"mem":  map[string]interface{}{"total": mem[0], "used": mem[1]},
		"swap": map[string]interface{}{"total": swap[0], "used": swap[1]},
		"disk": map[string]interface{}{"total": disk[0], "used": disk[1]},
	}
	if netIn >= 0 && netOut >= 0 {
		payload["net"] = map[string]interface{}{"in_speed": netIn, "out_speed": netOut}
	}
	return c.postJSON("/api/v2/server/machine/status", payload)
}

// injectAuth writes authentication fields into a payload map.
func (c *Client) injectAuth(m map[string]interface{}) {
	m["token"] = c.token
	if c.machineID > 0 {
		m["machine_id"] = c.machineID
		if c.nodeID > 0 {
			m["node_id"] = c.nodeID
		}
	} else {
		m["node_id"] = c.nodeID
		if c.nodeType != "" {
			m["node_type"] = c.nodeType
		}
	}
}

// authQuery builds URL query parameters for GET requests.
// F-N-24-01: the token is NOT part of the query any more — URLs land in
// panel/proxy/link logs and error contexts. The token travels in the
// X-Machine-Token header instead (see doRequestContext); only the
// non-secret identifiers (machine_id / node_id / node_type) stay in the
// query, matching the panel's AuthTransport header mapping.
func (c *Client) authQuery() url.Values {
	q := url.Values{}
	if c.machineID > 0 {
		q.Set("machine_id", strconv.Itoa(c.machineID))
		if c.nodeID > 0 {
			q.Set("node_id", strconv.Itoa(c.nodeID))
		}
	} else {
		q.Set("node_id", strconv.Itoa(c.nodeID))
		if c.nodeType != "" {
			q.Set("node_type", c.nodeType)
		}
	}
	return q
}

// postJSON marshals a map payload (with auth fields injected) and POSTs it.
func (c *Client) postJSON(path string, payload map[string]interface{}) error {
	return c.postJSONContext(context.Background(), path, payload)
}

func (c *Client) postJSONContext(ctx context.Context, path string, payload map[string]interface{}) error {
	c.injectAuth(payload)

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	resp, err := c.doRequestContext(ctx, "POST", path, body, "")
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	c.apiSuccess.Add(1)
	return nil
}

func (c *Client) doRequest(method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	return c.doRequestContext(context.Background(), method, path, body, ifNoneMatch)
}

func (c *Client) doRequestContext(ctx context.Context, method, path string, body []byte, ifNoneMatch string) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validatePanelBaseURL(c.baseURL); err != nil {
		c.apiFailure.Add(1)
		return nil, err
	}
	fullURL := c.baseURL + path

	var bodyReader io.Reader
	if method == "GET" {
		fullURL += "?" + c.authQuery().Encode()
	} else if body != nil {
		bodyReader = bytes.NewReader(body)
	} else {
		authOnly := make(map[string]interface{})
		c.injectAuth(authOnly)
		merged, _ := json.Marshal(authOnly)
		bodyReader = bytes.NewReader(merged)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, withoutRequestURL(err)
	}

	httpua.Apply(req)
	if c.token != "" {
		req.Header.Set("X-Machine-Token", c.token)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	nlog.Core().Debug("panel request", "method", method, "path", path)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.apiFailure.Add(1)
		return nil, withoutRequestURL(err)
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.apiSuccess.Add(1)
	} else {
		c.apiFailure.Add(1)
	}

	nlog.Core().Debug("panel response", "method", method, "path", path, "status", resp.StatusCode)
	return resp, nil
}

// withoutRequestURL keeps the transport cause and strips the credential-bearing URL.
func withoutRequestURL(err error) error {
	if e, ok := err.(*url.Error); ok {
		return &url.Error{Op: e.Op, URL: "[redacted]", Err: withoutRequestURL(e.Err)}
	}
	return err
}

// drainAndClose reads any remaining bytes (up to 512B) and closes the body.
// This allows the HTTP transport to reuse the underlying TCP connection.
func drainAndClose(body io.ReadCloser) {
	io.CopyN(io.Discard, body, 512)
	body.Close()
}

// APIMetrics holds aggregated API call statistics.
type APIMetrics struct {
	Success uint64
	Failure uint64
}

// SnapshotMetrics returns a snapshot of API metrics.
func (c *Client) SnapshotMetrics() APIMetrics {
	return APIMetrics{
		Success: c.apiSuccess.Load(),
		Failure: c.apiFailure.Load(),
	}
}
