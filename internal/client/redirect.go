// Package client validates a conservative subset of redirect URIs for future
// OIDC client registration. The provider library must also enforce these rules.
package client

import (
	"net"
	"net/url"
	"strings"
)

func ValidRedirect(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\\r\n\t#") {
		return false
	}
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Hostname() == "" || u.Path == "" || strings.Contains(u.Host, "*") || strings.Contains(u.Path, "*") {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback() && u.Port() != ""
}
func Matches(registered []string, requested string) bool {
	if !ValidRedirect(requested) {
		return false
	}
	for _, r := range registered {
		if r == requested && ValidRedirect(r) {
			return true
		}
	}
	return false
}
