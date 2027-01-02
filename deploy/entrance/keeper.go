// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// keeper asks Identity's own administration interface, over the private network
// that only Identity, the entrance and the admin app share. Its key may look
// after people. It cannot change the account rules or connect an app.
type keeper struct {
	at                    *url.URL
	host, space, clientID string
	key                   *ecdsa.PrivateKey
	client                *http.Client
	now                   func() time.Time

	mu    sync.Mutex
	token string
	until time.Time
}

// refused is an answer of Identity other than success.
type refused int

func (r refused) Error() string { return fmt.Sprintf("Identity answered %d", int(r)) }

var errKey = errors.New("the key cannot be read")

func readKey(file string) (*ecdsa.PrivateKey, error) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 4096 {
		return nil, errKey
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, errKey
	}
	block, rest := pem.Decode(text)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errKey
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errKey
	}
	return key, nil
}

var plainText = base64.RawURLEncoding

func random() string {
	var b [32]byte
	rand.Read(b[:]) // Never fails.
	return plainText.EncodeToString(b[:])
}

// proof is a statement signed for one use, which stands in for a shared secret.
func proof(key *ecdsa.PrivateKey, client, issuer string, now time.Time) (string, error) {
	public, err := key.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	point := public.Bytes() // 4, then x and y.
	x, y := plainText.EncodeToString(point[1:33]), plainText.EncodeToString(point[33:])
	id := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y)) // RFC 7638
	head, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": plainText.EncodeToString(id[:])})
	body, _ := json.Marshal(map[string]any{"iss": client, "sub": client, "aud": issuer, "jti": random(), "iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix()})
	text := plainText.EncodeToString(head) + "." + plainText.EncodeToString(body)
	sum := sha256.Sum256([]byte(text))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return text + "." + plainText.EncodeToString(signature), nil
}

func newEngine(host, space, clientID string, at *url.URL, key *ecdsa.PrivateKey) *keeper {
	return &keeper{at: at, host: host, space: space, clientID: clientID, key: key, now: time.Now, client: &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (e *keeper) issuer() string { return "https://" + e.host + "/realms/" + e.space }

func (e *keeper) send(ctx context.Context, method, path, kind, token string, body []byte, into any) error {
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(e.at.String(), "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Host = e.host
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", e.host)
	request.Header.Set("Accept", "application/json")
	if kind != "" {
		request.Header.Set("Content-Type", kind)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := e.client.Do(request)
	if err != nil {
		return errIdentity // The error itself could hold an address.
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return refused(response.StatusCode)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(into)
}

// tokens asks Identity's token endpoint as this client.
func (e *keeper) tokens(ctx context.Context, client string, form url.Values, into any) error {
	signed, err := proof(e.key, client, e.issuer(), e.now())
	if err != nil {
		return err
	}
	form.Set("client_id", client)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", signed)
	return e.send(ctx, http.MethodPost, "/realms/"+e.space+"/protocol/openid-connect/token", "application/x-www-form-urlencoded", "", []byte(form.Encode()), into)
}

func (e *keeper) signedIn(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token != "" && e.now().Before(e.until) {
		return e.token, nil
	}
	var got struct {
		Token string `json:"access_token"`
		For   int    `json:"expires_in"`
	}
	if err := e.tokens(ctx, e.clientID, url.Values{"grant_type": {"client_credentials"}}, &got); err != nil {
		return "", err
	}
	e.token, e.until = got.Token, e.now().Add(time.Duration(got.For)*time.Second-30*time.Second)
	return e.token, nil
}

// ask calls the administration interface of this Space.
func (e *keeper) ask(ctx context.Context, method, path string, payload, into any) error {
	token, err := e.signedIn(ctx)
	if err != nil {
		return err
	}
	var body []byte
	kind := ""
	if payload != nil {
		if body, err = json.Marshal(payload); err != nil {
			return err
		}
		kind = "application/json"
	}
	return e.send(ctx, method, "/admin/realms/"+e.space+path, kind, token, body, into)
}

func (e *keeper) get(ctx context.Context, path string, into any) error {
	return e.ask(ctx, http.MethodGet, path, nil, into)
}

// human is a person's account with everything that can sign that person in.
type human struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	First    string   `json:"firstName"`
	Last     string   `json:"lastName"`
	Email    string   `json:"email"`
	Enabled  bool     `json:"enabled"`
	Steps    []string `json:"requiredActions"`

	More map[string][]string `json:"attributes"`
	held []credential
}

type credential struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Label   string `json:"userLabel"`
	Created int64  `json:"createdDate"`
	Data    string `json:"credentialData"`
}

const passwordType = "password"

func (h *human) of(kind string) []credential {
	var found []credential
	for _, c := range h.held {
		if c.Type == kind {
			found = append(found, c)
		}
	}
	slices.SortFunc(found, func(x, y credential) int { return cmp.Compare(x.Created, y.Created) })
	return found
}

func (h *human) codes() (left int) {
	for _, c := range h.of(codesType) {
		var data struct {
			Left int `json:"remainingCodes"`
		}
		if json.Unmarshal([]byte(c.Data), &data) == nil {
			left += data.Left
		}
	}
	return left
}

func (h *human) name() string {
	return cmp.Or(strings.TrimSpace(h.First+" "+h.Last), h.Username)
}

// human reads one account. Service accounts are not people.
func (e *keeper) human(ctx context.Context, id string) (*human, error) {
	if !plainID.MatchString(id) {
		return nil, errGone
	}
	one := &human{}
	if err := e.get(ctx, "/users/"+id, one); err != nil {
		return nil, err
	}
	return one, e.get(ctx, "/users/"+id+"/credentials", &one.held)
}

func (e *keeper) people(ctx context.Context) ([]*human, error) {
	all := []*human{}
	for {
		var batch []*human
		if err := e.get(ctx, fmt.Sprintf("/users?first=%d&max=100&briefRepresentation=false", len(all)), &batch); err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		all = append(all, batch...)
	}
	for _, one := range all {
		if err := e.get(ctx, "/users/"+one.ID+"/credentials", &one.held); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// event is one line of Identity's own record. Identity keeps it for 30 days.
type event struct {
	ID      string            `json:"id"`
	At      int64             `json:"time"`
	Type    string            `json:"type"`
	Client  string            `json:"clientId"`
	User    string            `json:"userId"`
	Session string            `json:"sessionId"`
	Address string            `json:"ipAddress"`
	Details map[string]string `json:"details"`
}

// sitting is the sign-in that an event belongs to.
func (e event) sitting() string { return cmp.Or(e.Session, e.Details["code_id"]) }

// events returns what Identity recorded since then, oldest first.
func (e *keeper) events(ctx context.Context, since int64, user string, types ...string) ([]event, error) {
	query := url.Values{"type": types}
	if user != "" {
		query.Set("user", user)
	}
	found := []event{}
	for first := 0; ; first += 100 {
		query.Set("first", fmt.Sprint(first))
		query.Set("max", "100")
		var batch []event
		if err := e.get(ctx, "/events?"+query.Encode(), &batch); err != nil {
			return nil, err
		}
		for _, one := range batch {
			if one.At >= since {
				found = append(found, one)
			}
		}
		// Newest first, so an older one ends the search.
		if len(batch) < 100 || batch[len(batch)-1].At < since {
			break
		}
	}
	slices.SortStableFunc(found, func(x, y event) int { return cmp.Compare(x.At, y.At) })
	return found, nil
}

const justBefore = "just-before"

// proven says how a person had signed in for this sitting when something happened: the
// last time before it. During the very first set-up, the sign-in is only complete afterwards.
func proven(logins []event, user, sitting string, then int64) (how string, at int64) {
	for _, one := range logins {
		if how != "" && one.At > then {
			break
		}
		if one.Type != "LOGIN" || one.User != user || sitting == "" || one.sitting() != sitting {
			continue
		}
		switch kind := one.Details["credential_type"]; {
		case one.Details["custom_required_action"] != "":
			// The kind then says what was set up, and not how the person signed in just before.
			if how == "" {
				how, at = justBefore, one.At
			}
		case kind == passkeyType || kind == codesType || kind == passwordType:
			how, at = kind, one.At
		}
	}
	return how, at
}
