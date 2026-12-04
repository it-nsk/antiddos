// Package hostpattern validates and compares CAPTCHA site host patterns.
package hostpattern

import (
	"net/netip"
	"strings"
)

// ValidHost accepts lowercase ASCII DNS names, not IP addresses or patterns.
func ValidHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ToLower(host) != host || strings.HasSuffix(host, ".") || strings.ContainsAny(host, ":/%") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Valid accepts exact names or a leading wildcard matching subdomains only.
func Valid(pattern string) bool {
	if strings.HasPrefix(pattern, "*.") {
		return len(pattern) <= 253 && ValidHost(pattern[2:]) && strings.Contains(pattern[2:], ".")
	}
	return ValidHost(pattern)
}

func Match(pattern, host string) bool {
	if !Valid(pattern) || !ValidHost(host) {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1
	}
	return pattern == host
}

// Overlap reports whether two patterns can match the same hostname.
func Overlap(a, b string) bool {
	if !Valid(a) || !Valid(b) {
		return false
	}
	aw, bw := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*.")
	if !aw {
		return Match(b, a)
	}
	if !bw {
		return Match(a, b)
	}
	as, bs := a[1:], b[1:]
	return strings.HasSuffix(as, bs) || strings.HasSuffix(bs, as)
}
