package dnsproviders

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/namecheap"
)

// F-N-04-18: NAMECHEAP_API_ENDPOINT is taken from dns_env, which is
// panel-supplied configuration. Without validation the Namecheap API
// key and user would be sent to an arbitrary third-party endpoint
// (over plaintext http if so configured). Only the official
// production and sandbox HTTPS endpoints are accepted.
var namecheapAllowedHosts = map[string]bool{
	"api.namecheap.com":         true,
	"api.sandbox.namecheap.com": true,
}

func validateNamecheapEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil // empty = libdns default (official endpoint)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("namecheap: invalid NAMECHEAP_API_ENDPOINT %q: %w", raw, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("namecheap: NAMECHEAP_API_ENDPOINT must use https, got %q", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("namecheap: NAMECHEAP_API_ENDPOINT must not contain userinfo")
	}
	if !namecheapAllowedHosts[strings.ToLower(u.Hostname())] {
		return "", fmt.Errorf("namecheap: NAMECHEAP_API_ENDPOINT host %q is not an official Namecheap endpoint", u.Hostname())
	}
	return raw, nil
}

func init() {
	Register(&Provider{
		Names:   []string{"namecheap"},
		EnvVars: []string{"NAMECHEAP_API_KEY", "NAMECHEAP_API_USER", "NAMECHEAP_CLIENT_IP"},
		Build: func(env map[string]string) (certmagic.DNSProvider, error) {
			apiKey := firstOf(env, "NAMECHEAP_API_KEY")
			user := firstOf(env, "NAMECHEAP_API_USER", "NAMECHEAP_USER")
			if apiKey == "" || user == "" {
				return nil, missingEnvErr("namecheap", "NAMECHEAP_API_KEY", "NAMECHEAP_API_USER")
			}
			endpoint, err := validateNamecheapEndpoint(firstOf(env, "NAMECHEAP_API_ENDPOINT"))
			if err != nil {
				return nil, err
			}
			return &namecheap.Provider{
				APIKey:      apiKey,
				User:        user,
				APIEndpoint: endpoint,
				ClientIP:    firstOf(env, "NAMECHEAP_CLIENT_IP"),
			}, nil
		},
	})
}
