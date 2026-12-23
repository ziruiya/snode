package dnsproviders

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/namecheap"
)

func init() {
	Register(&Provider{
		Names:   []string{"namecheap"},
		EnvVars: []string{"NAMECHEAP_API_KEY", "NAMECHEAP_API_USER", "NAMECHEAP_USER", "NAMECHEAP_CLIENT_IP", "NAMECHEAP_API_ENDPOINT"},
		Build: func(env map[string]string) (certmagic.DNSProvider, error) {
			apiKey := firstOf(env, "NAMECHEAP_API_KEY")
			user := firstOf(env, "NAMECHEAP_API_USER", "NAMECHEAP_USER")
			if apiKey == "" || user == "" {
				return nil, missingAllEnvErr("namecheap", "NAMECHEAP_API_KEY", "NAMECHEAP_API_USER")
			}
			endpoint := firstOf(env, "NAMECHEAP_API_ENDPOINT")
			if err := validateNamecheapEndpoint(endpoint); err != nil {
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

// validateNamecheapEndpoint guards the credential-bearing Namecheap API
// endpoint (F-N-04-18). The provider sends APIKey+User to this endpoint, so
// an unvalidated dns_env value could exfiltrate those credentials to an
// arbitrary third party (in cleartext over http). Accepted forms:
//   - empty (libdns default: https://api.namecheap.com/xml.response)
//   - https on namecheap.com or a subdomain (covers api.sandbox.namecheap.com)
//   - http/https on a loopback host (local test servers only)
func validateNamecheapEndpoint(endpoint string) error {
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("dns provider %q: invalid NAMECHEAP_API_ENDPOINT %q", "namecheap", endpoint)
	}
	if u.User != nil {
		return fmt.Errorf("dns provider %q: NAMECHEAP_API_ENDPOINT must not contain userinfo", "namecheap")
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
		if u.Scheme == "http" || u.Scheme == "https" {
			return nil
		}
		return fmt.Errorf("dns provider %q: NAMECHEAP_API_ENDPOINT scheme must be http or https", "namecheap")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("dns provider %q: NAMECHEAP_API_ENDPOINT must use https (credentials are sent to this endpoint)", "namecheap")
	}
	if host != "namecheap.com" && !strings.HasSuffix(host, ".namecheap.com") {
		return fmt.Errorf("dns provider %q: NAMECHEAP_API_ENDPOINT host %q is not a namecheap.com endpoint (credentials would be sent to a third party)", "namecheap", host)
	}
	return nil
}
