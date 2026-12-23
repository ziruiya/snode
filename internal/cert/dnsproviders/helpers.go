package dnsproviders

import (
	"fmt"
	"strings"
)

// firstOf returns the value of the first non-empty env key from candidates.
// Lookup is case-sensitive (env keys are conventionally upper-case).
func firstOf(env map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(env[k]); v != "" {
			return v
		}
	}
	return ""
}

// missingEnvErr formats a "missing required env" error consistently. It is
// used when any ONE of the listed keys satisfies the requirement (the keys
// are aliases / alternatives for a single value).
func missingEnvErr(provider string, keys ...string) error {
	return fmt.Errorf("dns provider %q requires one of %s in dns_env", provider, strings.Join(keys, ", "))
}

// missingAllEnvErr is the counterpart for providers that need EVERY listed
// key at once (e.g. an access-key id plus its secret). Wording matters
// (F-N-04-13): telling operators "one of" for an all-required set sends
// them debugging with only half the credentials configured.
func missingAllEnvErr(provider string, keys ...string) error {
	return fmt.Errorf("dns provider %q requires all of %s in dns_env", provider, strings.Join(keys, ", "))
}
