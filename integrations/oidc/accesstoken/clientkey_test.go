// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func newTestKey(t *testing.T) *ClientKey {
	t.Helper()
	key, err := NewClientKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signedIn makes the stand-in accept only this key, once per assertion.
func (i *issuer) signedIn(t *testing.T, key *ClientKey, answer any) *[]jwt.Claims {
	t.Helper()
	var seen []jwt.Claims
	used := map[string]bool{}
	handler := func(w http.ResponseWriter, r *http.Request) {
		_, _, basic := r.BasicAuth()
		token, err := jwt.ParseSigned(r.PostFormValue("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		var got jwt.Claims
		if basic || err != nil || r.Method != http.MethodPost || r.URL.RawQuery != "" || r.PostFormValue("client_secret") != "" ||
			r.PostFormValue("client_id") != "mesh-api" || r.PostFormValue("client_assertion_type") != assertionType ||
			token.Headers[0].KeyID != key.public.KeyID || token.Claims(key.public.Key, &got) != nil || used[got.ID] {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		used[got.ID] = true
		seen = append(seen, got)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}
	i.set(func() { i.override["introspect"] = handler })
	return &seen
}

func TestSignedClientProvesItselfAnewForEachRequest(t *testing.T) {
	i, key := newIssuer(t), newTestKey(t)
	config := i.config()
	config.Secret, config.Key = "", key
	v, err := Connect(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	live := with(i.person(), claims{"active": true})
	seen := i.signedIn(t, key, live)
	token := sign(t, i.person(), nil, signingKey)
	for range 3 {
		if _, err := v.VerifyOnline(t.Context(), token, scope); err != nil {
			t.Fatal(err)
		}
	}
	if len(*seen) != 3 {
		t.Fatalf("%d requests", len(*seen))
	}
	for _, c := range *seen {
		if c.Issuer != "mesh-api" || c.Subject != "mesh-api" || len(c.Audience) != 1 || c.Audience[0] != i.name() || len(c.ID) < 22 {
			t.Fatalf("wrong assertion: %+v", c)
		}
		if life := c.Expiry.Time().Sub(c.IssuedAt.Time()); life != MaxAssertionLifetime || time.Since(c.IssuedAt.Time()) > time.Minute {
			t.Fatalf("lifetime %v", life)
		}
	}
	// A key Identity does not know is an outage for this service, never an acceptance.
	i.signedIn(t, newTestKey(t), live)
	_, err = v.VerifyOnline(t.Context(), token, scope)
	denied(t, err, Unavailable, "introspection")
}

func TestSignedClientExchanges(t *testing.T) {
	i, key := newIssuer(t), newTestKey(t)
	config := i.config()
	config.Secret, config.Key = "", key
	person := i.person()
	i.swaps(t, swapped(person), nil)
	var forms []url.Values
	answer := claims{"access_token": sign(t, swapped(person), nil, signingKey), "issued_token_type": accessTokenType, "token_type": "Bearer"}
	i.set(func() {
		i.override["token"] = func(w http.ResponseWriter, r *http.Request) {
			if _, _, basic := r.BasicAuth(); basic || r.ParseForm() != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			forms = append(forms, r.PostForm)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(answer)
		}
	})
	v, err := Connect(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	swap, err := v.Exchange(scope, "wardveil.status.read")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := swap.Token(t.Context(), sign(t, person, nil, signingKey)); err != nil || got != answer["access_token"] {
		t.Fatalf("exchange: %v", err)
	}
	if len(forms) != 1 {
		t.Fatalf("%d exchange requests", len(forms))
	}
	form := forms[0]
	token, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var got jwt.Claims
	if err := token.Claims(key.public.Key, &got); err != nil || got.Subject != "mesh-api" || form.Get("grant_type") != exchangeGrant || form.Has("client_secret") {
		t.Fatalf("wrong exchange login: %v %v", err, got)
	}
}

func TestExactlyOneCredential(t *testing.T) {
	i := newIssuer(t)
	both, neither := i.config(), i.config()
	both.Key, neither.Secret = newTestKey(t), ""
	for name, c := range map[string]Config{"both": both, "neither": neither} {
		if _, err := Connect(t.Context(), c); !errors.Is(err, ErrConfiguration) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClientKeyFile(t *testing.T) {
	folder, key := t.TempDir(), newTestKey(t)
	path := filepath.Join(folder, "client.key")
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info.Mode(), err)
	}
	loaded, err := LoadClientKey(path)
	if err != nil || loaded.public.KeyID != key.public.KeyID || !loaded.private.Equal(key.private) {
		t.Fatalf("round trip: %v", err)
	}
	if err := newTestKey(t).Save(path); !errors.Is(err, ErrClientKey) {
		t.Fatal("an existing key was replaced")
	}
	if again, err := LoadClientKey(path); err != nil || !again.private.Equal(key.private) {
		t.Fatal("the existing key changed")
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, private any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	bigger, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"empty": nil, "text": []byte("not a key"), "rsa": encode(pemType, signingKey), "p384": encode(pemType, bigger),
		"wrong type": encode("EC PRIVATE KEY", key.private), "two keys": append(bytes.Clone(good), good...),
		"cut short": good[:len(good)/2], "oversized": append(bytes.Repeat([]byte("\n"), maxKeyFile), good...),
	} {
		bad := filepath.Join(folder, strings.ReplaceAll(name, " ", "-"))
		if err := os.WriteFile(bad, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClientKey(bad); !errors.Is(err, ErrClientKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LoadClientKey(filepath.Join(folder, "absent")); !errors.Is(err, ErrClientKey) {
		t.Error("absent file")
	}
	if _, err := LoadClientKey(folder); !errors.Is(err, ErrClientKey) {
		t.Error("folder")
	}
	if runtime.GOOS == "windows" {
		return
	}
	link := filepath.Join(folder, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientKey(link); !errors.Is(err, ErrClientKey) {
		t.Error("link")
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClientKey(path); !errors.Is(err, ErrClientKey) {
			t.Errorf("mode %o", mode)
		}
	}
}

func TestPublicKeysHoldNothingPrivate(t *testing.T) {
	one, two := newTestKey(t), newTestKey(t)
	set, err := PublicKeys(one, two)
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Keys []map[string]string }
	if err := json.Unmarshal(set, &got); err != nil || len(got.Keys) != 2 {
		t.Fatalf("%v %d", err, len(got.Keys))
	}
	for n, key := range got.Keys {
		want := []*ClientKey{one, two}[n]
		if len(key) != 7 || key["kty"] != "EC" || key["crv"] != "P-256" || key["alg"] != "ES256" || key["use"] != "sig" ||
			key["kid"] != want.public.KeyID || key["x"] == "" || key["y"] == "" {
			t.Errorf("wrong public key: %v", key)
		}
	}
	for _, keys := range [][]*ClientKey{nil, {one, one}, {one, two, newTestKey(t)}} {
		if _, err := PublicKeys(keys...); !errors.Is(err, ErrClientKey) {
			t.Errorf("%d keys accepted", len(keys))
		}
	}
	// Printing a configuration must not reveal the key.
	text := fmt.Sprintf("%v %+v %#v %s", one, one, one, one)
	if text != strings.TrimSpace(strings.Repeat("ClientKey("+one.public.KeyID+") ", 4)) {
		t.Error("a printed key shows more than its ID")
	}
	if data, err := json.Marshal(one); err != nil || string(data) != "{}" {
		t.Error("an encoded key is not empty")
	}
}

func TestSignInAddsAFreshProofToAForm(t *testing.T) {
	key, err := NewClientKey()
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://identity.example.invalid/realms/personal"
	form := url.Values{"grant_type": {"refresh_token"}, "client_secret": {"left over"}, "client_assertion": {"old", "older"}}
	seen := map[string]bool{}
	for range 2 {
		if err := key.SignIn(form, "shield-web", issuer); err != nil {
			t.Fatal(err)
		}
		if form.Has("client_secret") || form.Get("grant_type") != "refresh_token" || form.Get("client_id") != "shield-web" ||
			form.Get("client_assertion_type") != assertionType || len(form["client_assertion"]) != 1 {
			t.Fatal("wrong form", form)
		}
		token, err := jwt.ParseSigned(form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		var c jwt.Claims
		if err := token.Claims(&key.private.PublicKey, &c); err != nil {
			t.Fatal(err)
		}
		life := c.Expiry.Time().Sub(c.IssuedAt.Time())
		if c.Issuer != "shield-web" || c.Subject != "shield-web" || len(c.Audience) != 1 || c.Audience[0] != issuer ||
			c.ID == "" || seen[c.ID] || life <= 0 || life > MaxAssertionLifetime {
			t.Fatalf("wrong proof: %+v", c)
		}
		seen[c.ID] = true
	}
	for name, err := range map[string]error{
		"no key":    (*ClientKey)(nil).SignIn(url.Values{}, "shield-web", issuer),
		"empty key": new(ClientKey).SignIn(url.Values{}, "shield-web", issuer),
		"no form":   key.SignIn(nil, "shield-web", issuer),
		"no client": key.SignIn(url.Values{}, "", issuer),
		"no issuer": key.SignIn(url.Values{}, "shield-web", ""),
		"no TLS":    key.SignIn(url.Values{}, "shield-web", "http://identity.example.invalid/realms/personal"),
	} {
		if !errors.Is(err, ErrClientKey) {
			t.Error(name, err)
		}
	}
}
