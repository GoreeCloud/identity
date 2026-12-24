// SPDX-License-Identifier: Apache-2.0
package main

import (
	"testing"
	"time"
)

const (
	service    = "10.0.0.5"
	discovery  = "/realms/personal/.well-known/openid-configuration"
	protocol   = "/realms/personal/protocol/openid-connect/"
	introspect = protocol + "token/introspect"
)

func TestServicesReachOnlyTokens(t *testing.T) {
	r := newRigAt(t, newServiceDoor)
	allowed := map[string]string{discovery: "GET", protocol + "certs": "GET", protocol + "userinfo": "GET", protocol + "token": "POST", introspect: "POST", protocol + "revoke": "POST"}
	for target, method := range allowed {
		body := ""
		if method == "POST" {
			body = "token=x&client_id=y"
		}
		if got := r.ask(method, target, service, body); got != 200 {
			t.Errorf("%s %s: %d", method, target, got)
		}
	}
	passed := len(r.seen)
	for _, target := range []string{"/", form, protocol + "auth", protocol + "logout", protocol + "userinfo/", protocol + "registrations", protocol + "ext/x", protocol + "token/",
		protocol + "token/introspect/x", protocol + "certs;x", protocol + "%63erts", protocol + "../../account", "/resources/abc/x.css", "/admin/realms", "/realms/personal",
		"/realms/personal/account", "/realms/personal/clients-registrations/default", "/realms/master/protocol/openid-connect/token",
		"/realms/personal2/protocol/openid-connect/certs", "/metrics"} {
		for _, method := range []string{"GET", "POST"} {
			if got := r.ask(method, target, service, ""); got != 404 {
				t.Errorf("%s %s: %d", method, target, got)
			}
		}
	}
	for target, method := range allowed {
		for _, other := range []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"} {
			if other != method && r.ask(other, target, service, "") != 404 {
				t.Errorf("%s %s was let through", other, target)
			}
		}
	}
	if got := r.ask("POST", protocol+"token", service, "grant_type=password&username=alex&password=x"); got != 400 {
		t.Errorf("a password grant: %d", got)
	}
	if got := r.ask("GET", discovery, "", ""); got != 400 {
		t.Errorf("not from the web server: %d", got)
	}
	if len(r.seen) != passed {
		t.Fatal("a refused request reached Identity")
	}
}

// One busy service asks 100 times a second for a minute. A visitor may not.
func TestServicesMayAskOften(t *testing.T) {
	refused := func(r *rig) (count int) {
		for range 60 * 100 {
			if r.ask("POST", introspect, service, "token=x") == 429 {
				count++
			}
			r.clock = r.clock.Add(10 * time.Millisecond)
		}
		return count
	}
	if got := refused(newRigAt(t, newServiceDoor)); got != 0 {
		t.Errorf("a service was refused %d times", got)
	}
	if got := refused(newRig(t)); got < 5000 {
		t.Errorf("a visitor was refused only %d times", got)
	}
}

func TestABrokenServiceIsLimited(t *testing.T) {
	r := newRigAt(t, newServiceDoor)
	for range serviceBurst {
		r.ask("GET", discovery, service, "")
	}
	if got := r.ask("GET", discovery, service, ""); got != 429 {
		t.Errorf("flood: %d", got)
	}
	if got := r.ask("GET", discovery, "10.0.0.6", ""); got != 200 {
		t.Errorf("another service: %d", got)
	}
	for range maxServicesOpen {
		r.open <- struct{}{}
	}
	if got := r.ask("GET", discovery, "10.0.0.7", ""); got != 503 {
		t.Errorf("too many at once: %d", got)
	}
}
