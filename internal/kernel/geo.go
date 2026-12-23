package kernel

import (
	"strings"

	"github.com/ziruiya/xboard-node/internal/model"
)

// geoPrefixed reports whether value carries the given geo prefix
// ("geoip:" / "geosite:"). F-N-13-04/F-N-13-08: this is the SINGLE
// implementation of geo-prefix detection for the whole kernel
// package — panel-issued case variants ("GeoIP:", "GeoSite:") must
// match, and the panel-rule detector (NeedsGeoIP/NeedsGeoSite) and
// the structured-rule detector (NeedsGeoIPRules/NeedsGeoSiteRules in
// custom_route_compile.go) share it so the two can never drift apart.
func geoPrefixed(value, prefix string) bool {
	return len(value) >= len(prefix) && strings.EqualFold(value[:len(prefix)], prefix)
}

// NeedsGeoIP returns true when any panel route rule contains a "geoip:" match entry.
func NeedsGeoIP(routes []model.RouteRule) bool {
	for _, r := range routes {
		for _, m := range r.Match {
			if geoPrefixed(m, "geoip:") {
				return true
			}
		}
	}
	return false
}

// NeedsGeoSite returns true when any panel route rule contains a "geosite:" match entry.
func NeedsGeoSite(routes []model.RouteRule) bool {
	for _, r := range routes {
		for _, m := range r.Match {
			if geoPrefixed(m, "geosite:") {
				return true
			}
		}
	}
	return false
}
