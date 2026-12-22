// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const ownerScope = "wardveil.status.read"

// swaps makes the stand-in offer exchange. It answers with c, signed.
func (i *issuer) swaps(t *testing.T, c claims, extra claims) *[]url.Values {
	t.Helper()
	var forms []url.Values
	token := sign(t, c, nil, signingKey)
	i.set(func() {
		i.override["openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claims{"issuer": i.name(), "jwks_uri": i.name() + "/certs",
				"introspection_endpoint": i.name() + "/introspect", "token_endpoint": i.name() + "/token"})
		}
		i.override["token"] = func(w http.ResponseWriter, r *http.Request) {
			id, password, _ := r.BasicAuth()
			if r.Method != http.MethodPost || r.URL.RawQuery != "" || id != "mesh-api" || password != "synthetic+secret%2Fwith%2Breserved" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = r.ParseForm()
			forms = append(forms, r.PostForm)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(with(claims{"access_token": token, "issued_token_type": accessTokenType, "token_type": "Bearer"}, extra))
		}
	})
	return &forms
}

func swapped(c claims) claims {
	return with(c, claims{"aud": "wardveil-api", "client_id": "mesh-api", "azp": "mesh-api", "scope": ownerScope, "jti": "token-2"})
}

func TestExchangeKeepsTheCallerAndNamesOneOwner(t *testing.T) {
	for _, caller := range []func(*issuer) claims{(*issuer).person, (*issuer).service} {
		i := newIssuer(t)
		from := caller(i)
		original := sign(t, from, nil, signingKey)
		forms := i.swaps(t, swapped(from), nil)
		e, err := i.connect(t).Exchange(scope, ownerScope)
		if err != nil {
			t.Fatal(err)
		}
		token, err := e.Token(t.Context(), original)
		if err != nil || token == "" || token == original {
			t.Fatal(err)
		}
		want := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {original},
			"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
			"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "audience": {"wardveil-api"}, "scope": {ownerScope}}
		if len(*forms) != 1 || (*forms)[0].Encode() != want.Encode() {
			t.Fatal("unexpected exchange request")
		}
	}
}

func TestExchangeRefusesUnusableCallersBeforeAsking(t *testing.T) {
	i := newIssuer(t)
	forms := i.swaps(t, swapped(i.person()), nil)
	e, err := i.connect(t).Exchange(scope, ownerScope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Token(t.Context(), "")
	denied(t, err, InvalidToken, "size")
	_, err = e.Token(t.Context(), sign(t, i.person(), nil, strangerKey))
	denied(t, err, InvalidToken, "signature")
	_, err = e.Token(t.Context(), sign(t, with(i.person(), claims{"scope": "openid"}), nil, signingKey))
	denied(t, err, InsufficientScope, "scope")
	_, err = e.Token(t.Context(), sign(t, swapped(i.person()), nil, signingKey))
	denied(t, err, InvalidToken, "audience")
	if len(*forms) != 0 {
		t.Fatal("an unusable token was sent for exchange")
	}
}

func TestExchangeRefusesAWrongAnswer(t *testing.T) {
	now := time.Now().Unix()
	for name, c := range map[string]struct{ token, answer claims }{
		"other subject":      {token: claims{"sub": "subject-2"}},
		"other owner":        {token: claims{"aud": "relay-api"}},
		"two owners":         {token: claims{"aud": []string{"wardveil-api", "relay-api"}}},
		"extra scope":        {token: claims{"scope": ownerScope + " wardveil.events.read"}},
		"wrong scope":        {token: claims{"scope": "wardveil.events.read"}},
		"other client":       {token: claims{"client_id": "mesh-desktop", "azp": "mesh-desktop"}},
		"other caller type":  {token: claims{"auth_time": nil}},
		"outlives original":  {token: claims{"iat": now + 2, "exp": now + 302}},
		"other issuer":       {token: claims{"iss": "https://identity.example.invalid/realms/personal"}},
		"refresh token":      {answer: claims{"refresh_token": "synthetic"}},
		"ID token":           {answer: claims{"id_token": "synthetic"}},
		"other token kind":   {answer: claims{"issued_token_type": "urn:ietf:params:oauth:token-type:refresh_token"}},
		"not a bearer token": {answer: claims{"token_type": "DPoP"}},
		"no token":           {answer: claims{"access_token": nil}},
	} {
		t.Run(name, func(t *testing.T) {
			i := newIssuer(t)
			original := with(i.person(), claims{"iat": now, "exp": now + 300})
			i.swaps(t, with(swapped(original), c.token), c.answer)
			e, err := i.connect(t).Exchange(scope, ownerScope)
			if err != nil {
				t.Fatal(err)
			}
			token, err := e.Token(t.Context(), sign(t, original, nil, signingKey))
			var d *Denied
			if token != "" || !errors.As(err, &d) || d.Code != Unavailable || !strings.HasPrefix(d.Reason, "exchange") {
				t.Fatal("wrong answer accepted", err)
			}
		})
	}
}

func TestExchangeFailsClosed(t *testing.T) {
	i := newIssuer(t)
	i.swaps(t, swapped(i.person()), nil)
	v := i.connect(t)
	e, err := v.Exchange(scope, ownerScope)
	if err != nil {
		t.Fatal(err)
	}
	original := sign(t, i.person(), nil, signingKey)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	// Cancellation can be noticed at the key check or at the exchange.
	var d *Denied
	if token, err := e.Token(cancelled, original); token != "" || !errors.As(err, &d) || d.Code != Unavailable {
		t.Fatal("cancelled exchange", err)
	}
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusFound, http.StatusBadGateway} {
		i.set(func() {
			i.override["token"] = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", i.name()+"/certs")
				w.WriteHeader(status)
			}
		})
		_, err = e.Token(t.Context(), original)
		denied(t, err, Unavailable, "exchange")
	}
}

func TestExchangeConfiguration(t *testing.T) {
	i := newIssuer(t)
	if _, err := i.connect(t).Exchange(scope, ownerScope); !errors.Is(err, ErrConfiguration) {
		t.Fatal("exchange offered without a token endpoint", err)
	}
	i.swaps(t, swapped(i.person()), nil)
	v := i.connect(t)
	for _, forwards := range []string{"", "mesh.status.read", "wardveil.status.write", "wardveil.*.read", "wardveil.read", ownerScope + " openid", ownerScope + "\n"} {
		if _, err := v.Exchange(scope, forwards); !errors.Is(err, ErrConfiguration) {
			t.Errorf("accepted %q", forwards)
		}
	}
	if _, err := v.Exchange("", ownerScope); !errors.Is(err, ErrConfiguration) {
		t.Error("accepted an empty scope")
	}
	i.set(func() {
		i.override["openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(claims{"issuer": i.name(), "jwks_uri": i.name() + "/certs",
				"introspection_endpoint": i.name() + "/introspect", "token_endpoint": "https://identity.example.invalid/realms/personal/token"})
		}
	})
	if _, err := Connect(t.Context(), i.config()); !errors.Is(err, ErrConfiguration) {
		t.Fatal("accepted a token endpoint on another host", err)
	}
}
