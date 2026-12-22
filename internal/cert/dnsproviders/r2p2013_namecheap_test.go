package dnsproviders

import "testing"

// F-N-04-18 (R2-P2-013): NAMECHEAP_API_ENDPOINT must be an official
// Namecheap HTTPS endpoint; anything else would send the API key and
// user to a third-party (or plaintext) endpoint.
func TestR2P2013NamecheapEndpointValidation(t *testing.T) {
	p, ok := Get("namecheap")
	if !ok {
		t.Fatal("namecheap provider not registered")
	}
	base := map[string]string{"NAMECHEAP_API_KEY": "k", "NAMECHEAP_API_USER": "u"}
	bad := []string{
		"http://api.namecheap.com/xml.response", // plaintext
		"https://evil.example.com/xml.response", // third party
		"https://api.namecheap.com.evil.com/x",  // lookalike host
		"https://user:pass@api.namecheap.com/x", // userinfo
		"api.namecheap.com/xml.response",        // no scheme
		"ftp://api.namecheap.com/x",             // wrong scheme
	}
	for _, ep := range bad {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		env["NAMECHEAP_API_ENDPOINT"] = ep
		if _, err := p.Build(env); err == nil {
			t.Errorf("endpoint %q: expected error, got nil", ep)
		}
	}
	good := []string{"", "https://api.namecheap.com/xml.response", "https://api.sandbox.namecheap.com/xml.response"}
	for _, ep := range good {
		env := map[string]string{}
		for k, v := range base {
			env[k] = v
		}
		if ep != "" {
			env["NAMECHEAP_API_ENDPOINT"] = ep
		}
		prov, err := p.Build(env)
		if err != nil {
			t.Errorf("endpoint %q: unexpected error %v", ep, err)
			continue
		}
		if prov == nil {
			t.Errorf("endpoint %q: nil provider", ep)
		}
	}
}
