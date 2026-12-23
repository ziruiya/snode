package dnsproviders

// Round-2 batch R2-P3-015 (findings F-N-04-02..26) regression tests.
// All credential values below are fictional placeholders; Build only
// constructs the libdns provider struct, it never contacts the provider.

import (
	"strings"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/duckdns"
	"github.com/libdns/route53"
)

// aliasOnlyEnv lists, per provider, an env map that uses ONLY non-canonical
// alias names. Building successfully proves the alias is accepted; the test
// also asserts every alias used is declared in the provider's EnvVars
// (the documentation/error-message surface, registry.go).
var aliasOnlyEnv = map[string]map[string]string{
	"alidns":         {"ALI_ACCESS_KEY_ID": "x", "ALI_ACCESS_KEY_SECRET": "y"},
	"azure":          {"AZURE_SUBSCRIPTION_ID": "x", "AZURE_RESOURCE_GROUP": "y"},
	"bunny":          {"BUNNY_API_KEY": "x"},
	"cloudflare":     {"CLOUDFLARE_API_TOKEN": "x"},
	"desec":          {"DESEC_API_TOKEN": "x"},
	"digitalocean":   {"DIGITALOCEAN_API_TOKEN": "x"},
	"duckdns":        {"DUCKDNS_API_TOKEN": "x"},
	"gandi":          {"GANDI_PERSONAL_ACCESS_TOKEN": "x"},
	"godaddy":        {"GODADDY_API_KEY": "k", "GODADDY_API_SECRET": "s"},
	"googleclouddns": {"GOOGLE_PROJECT_ID": "p", "GOOGLE_APPLICATION_CREDENTIALS": "/nonexistent/sa.json"},
	"hetzner":        {"HETZNER_DNS_API_TOKEN": "x"},
	"huaweicloud":    {"HUAWEI_ACCESS_KEY_ID": "x", "HUAWEI_SECRET_ACCESS_KEY": "y", "HUAWEI_REGION": "cn-north-4"},
	"linode":         {"LINODE_API_TOKEN": "x"},
	"namecheap":      {"NAMECHEAP_API_KEY": "x", "NAMECHEAP_USER": "u"},
	"netlify":        {"NETLIFY_API_TOKEN": "x"},
	"porkbun":        {"PORKBUN_API_KEY": "k", "PORKBUN_SECRET_API_KEY": "s"},
	"tencentcloud":   {"TENCENT_SECRET_ID": "x", "TENCENT_SECRET_KEY": "y"},
	"vultr":          {"VULTR_API_KEY": "x"},
}

func TestR2P3015AliasesBuildAndAreDeclared(t *testing.T) {
	for canonical, env := range aliasOnlyEnv {
		p, ok := Get(canonical)
		if !ok {
			t.Fatalf("provider %q not registered", canonical)
		}
		if _, err := p.Build(env); err != nil {
			t.Errorf("%s: Build with alias-only env failed: %v", canonical, err)
		}
		declared := map[string]bool{}
		for _, v := range p.EnvVars {
			declared[v] = true
		}
		for k := range env {
			if !declared[k] {
				t.Errorf("%s: env var %s is accepted by Build but missing from EnvVars %v", canonical, k, p.EnvVars)
			}
		}
	}
}

// F-N-04-09: DUCKDNS_OVERRIDE_DOMAIN changes the issued domain, so it must
// be declared and must actually reach the provider struct.
func TestR2P3015DuckDNSOverrideDomainDeclared(t *testing.T) {
	p, _ := Get("duckdns")
	declared := map[string]bool{}
	for _, v := range p.EnvVars {
		declared[v] = true
	}
	if !declared["DUCKDNS_OVERRIDE_DOMAIN"] {
		t.Fatalf("DUCKDNS_OVERRIDE_DOMAIN not in EnvVars %v", p.EnvVars)
	}
	prov, err := p.Build(map[string]string{"DUCKDNS_TOKEN": "x", "DUCKDNS_OVERRIDE_DOMAIN": "example.duckdns.org"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	dd, ok := prov.(*duckdns.Provider)
	if !ok {
		t.Fatalf("Build returned %T, want *duckdns.Provider", prov)
	}
	if dd.OverrideDomain != "example.duckdns.org" {
		t.Errorf("OverrideDomain = %q, want example.duckdns.org", dd.OverrideDomain)
	}
}

// F-N-04-23: AWS_DEFAULT_REGION must be declared and consumed.
func TestR2P3015Route53DefaultRegionDeclared(t *testing.T) {
	p, _ := Get("route53")
	declared := map[string]bool{}
	for _, v := range p.EnvVars {
		declared[v] = true
	}
	if !declared["AWS_DEFAULT_REGION"] {
		t.Fatalf("AWS_DEFAULT_REGION not in EnvVars %v", p.EnvVars)
	}
	prov, err := p.Build(map[string]string{"AWS_DEFAULT_REGION": "eu-west-1"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	r53, ok := prov.(*route53.Provider)
	if !ok {
		t.Fatalf("Build returned %T, want *route53.Provider", prov)
	}
	if r53.Region != "eu-west-1" {
		t.Errorf("Region = %q, want eu-west-1", r53.Region)
	}
}

// F-N-04-13: providers that need ALL of several keys must say "all of",
// not "one of"; single-value providers keep "one of" and must list every
// accepted alternative (F-N-04-06 for cloudflare).
func TestR2P3015MissingEnvWording(t *testing.T) {
	allRequired := []string{"alidns", "azure", "huaweicloud", "namecheap", "ovh", "porkbun", "tencentcloud"}
	for _, name := range allRequired {
		p, _ := Get(name)
		_, err := p.Build(map[string]string{})
		if err == nil {
			t.Errorf("%s: Build with empty env succeeded, want error", name)
			continue
		}
		if !strings.Contains(err.Error(), "requires all of") {
			t.Errorf("%s: error %q does not say 'requires all of'", name, err)
		}
		if strings.Contains(err.Error(), "requires one of") {
			t.Errorf("%s: error %q misleadingly says 'requires one of'", name, err)
		}
	}
	p, _ := Get("cloudflare")
	_, err := p.Build(map[string]string{})
	if err == nil {
		t.Fatal("cloudflare: Build with empty env succeeded, want error")
	}
	for _, want := range []string{"CLOUDFLARE_DNS_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("cloudflare missing-env error %q does not list %s", err, want)
		}
	}
}

// googleclouddns stays excluded from TestProvidersValidateMissingEnv; its
// project requirement is pinned here instead (see registry_test.go note).
func TestR2P3015GoogleCloudDNSRequiresProject(t *testing.T) {
	p, _ := Get("googleclouddns")
	if _, err := p.Build(map[string]string{}); err == nil {
		t.Fatal("googleclouddns built with empty env; expected missing-project error")
	}
	if _, err := p.Build(map[string]string{"GCP_PROJECT": "proj"}); err != nil {
		t.Fatalf("googleclouddns Build with GCP_PROJECT alias failed: %v", err)
	}
}

// F-N-04-22: azure must error on empty env (it requires subscription +
// resource group). This is also exercised by TestProvidersValidateMissingEnv
// now that azure is no longer excluded there.
func TestR2P3015AzureRequiresSubscriptionAndResourceGroup(t *testing.T) {
	p, _ := Get("azure")
	if _, err := p.Build(map[string]string{}); err == nil {
		t.Fatal("azure built with empty env; expected missing-env error")
	}
	if _, err := p.Build(map[string]string{"AZURE_SUBSCRIPTION_ID": "s"}); err == nil {
		t.Fatal("azure built with subscription only; expected missing-env error")
	}
	if _, err := p.Build(map[string]string{"AZURE_SUBSCRIPTION_ID": "s", "AZURE_RESOURCE_GROUP": "rg"}); err != nil {
		t.Fatalf("azure Build with sub + AZURE_RESOURCE_GROUP alias failed: %v", err)
	}
}

// F-N-04-18: the namecheap endpoint receives the API key + user, so only
// https on namecheap.com (or loopback for tests) may pass.
func TestR2P3015NamecheapEndpointGuard(t *testing.T) {
	p, _ := Get("namecheap")
	base := map[string]string{"NAMECHEAP_API_KEY": "x", "NAMECHEAP_API_USER": "u"}
	withEndpoint := func(ep string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		m["NAMECHEAP_API_ENDPOINT"] = ep
		return m
	}
	valid := []string{
		"",
		"https://api.namecheap.com/xml.response",
		"https://api.sandbox.namecheap.com/xml.response",
		"http://127.0.0.1:18080/xml.response",
		"https://localhost:18443/xml.response",
	}
	for _, ep := range valid {
		if _, err := p.Build(withEndpoint(ep)); err != nil {
			t.Errorf("endpoint %q: Build failed: %v", ep, err)
		}
	}
	invalid := []string{
		"http://api.namecheap.com/xml.response",    // cleartext to the real API
		"https://evil.example.com/xml.response",    // third party over https
		"https://namecheap.com.evil.example.com/x", // look-alike host
		"http://192.0.2.10/xml.response",           // arbitrary http host
		"api.namecheap.com/xml.response",           // no scheme/host
		"ftp://api.namecheap.com/xml.response",     // wrong scheme
	}
	for _, ep := range invalid {
		if _, err := p.Build(withEndpoint(ep)); err == nil {
			t.Errorf("endpoint %q: Build succeeded, want guard error", ep)
		}
	}
}

// F-N-04-21: a Register that panics part-way must leave no trace in the
// registry (no half-registered names, no ordered entry).
func TestR2P3015RegisterAtomicOnPanic(t *testing.T) {
	dummy := func(env map[string]string) (certmagic.DNSProvider, error) { return nil, nil }
	before := len(List())

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Register with duplicate names in one provider did not panic")
			}
		}()
		Register(&Provider{Names: []string{"r2p3015atomic-a", "R2P3015Atomic-A"}, Build: dummy})
	}()
	if _, ok := Get("r2p3015atomic-a"); ok {
		t.Error("half-registered name r2p3015atomic-a is visible after panic")
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("Register with trailing empty name did not panic")
			}
		}()
		Register(&Provider{Names: []string{"r2p3015atomic-b", "  "}, Build: dummy})
	}()
	if _, ok := Get("r2p3015atomic-b"); ok {
		t.Error("half-registered name r2p3015atomic-b is visible after panic")
	}
	if got := len(List()); got != before {
		t.Errorf("List() length changed after panicked Register: %d -> %d", before, got)
	}
}
