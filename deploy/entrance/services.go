// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/url"
	"time"
)

const (
	// A service asks about a token for each request that it answers, so it asks
	// far more often than a person. This allows 200 a second.
	serviceBurst, serviceRefill = 1000, 5 * time.Millisecond
	// Separate from visitors, so that neither can take every place.
	maxServicesOpen = 64
)

// newServiceDoor is for services on the same machine. The web server sends a
// request here only if it came over the private network for services. They can
// ask for tokens and ask about them, and with a person's token ask who that is.
// They reach no sign-in page.
func newServiceDoor(host, space string, identity *url.URL) *entrance {
	e := newEntrance(host, space, identity)
	e.requests, e.open = newAllowance(serviceBurst, serviceRefill), make(chan struct{}, maxServicesOpen)
	e.allowed = e.checkingTokens
	return e
}

func (e *entrance) checkingTokens(r *http.Request) bool {
	if !plain(r) {
		return false
	}
	realm := "/realms/" + e.space
	switch r.URL.Path {
	case realm + "/.well-known/openid-configuration", realm + "/protocol/openid-connect/certs", realm + "/protocol/openid-connect/userinfo":
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	case realm + "/protocol/openid-connect/token", realm + "/protocol/openid-connect/token/introspect", realm + "/protocol/openid-connect/revoke":
		return r.Method == http.MethodPost
	}
	return false
}
