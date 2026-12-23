// SPDX-License-Identifier: Apache-2.0
package accesstoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// MaxAssertionLifetime matches the limit in each client's registration.
	MaxAssertionLifetime = 60 * time.Second
	assertionType        = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	pemType              = "PRIVATE KEY"
	maxKeyFile           = 4096
)

// ErrClientKey reports an unusable key file. It never contains key material.
var ErrClientKey = errors.New("unusable client key")

// ClientKey signs this service in to Identity with a P-256 key (ES256), so that
// no shared secret exists. Identity holds only the public half.
type ClientKey struct {
	private *ecdsa.PrivateKey
	public  jose.JSONWebKey
	signer  jose.Signer
}

// NewClientKey makes a key in memory.
func NewClientKey() (*ClientKey, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, ErrClientKey
	}
	return newClientKey(private)
}

func newClientKey(private *ecdsa.PrivateKey) (*ClientKey, error) {
	if private == nil || private.Curve != elliptic.P256() {
		return nil, ErrClientKey
	}
	public := jose.JSONWebKey{Key: &private.PublicKey, Algorithm: string(jose.ES256), Use: "sig"}
	thumbprint, err := public.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, ErrClientKey
	}
	public.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: private, KeyID: public.KeyID}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, ErrClientKey
	}
	return &ClientKey{private, public, signer}, nil
}

// LoadClientKey reads a PKCS #8 PEM file that only its owner can read.
func LoadClientKey(path string) (*ClientKey, error) {
	named, err := os.Lstat(path)
	if err != nil || !named.Mode().IsRegular() {
		return nil, ErrClientKey
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrClientKey
	}
	defer file.Close()
	info, err := file.Stat()
	// Windows reports no usable permission bits. Protect the folder there.
	if err != nil || !os.SameFile(named, info) || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, ErrClientKey
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyFile+1))
	if err != nil || len(data) > maxKeyFile {
		return nil, ErrClientKey
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != pemType || len(rest) != 0 {
		return nil, ErrClientKey
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	private, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		return nil, ErrClientKey
	}
	return newClientKey(private)
}

// Save writes the key to a new file that only its owner can read. It never
// replaces a file.
func (k *ClientKey) Save(path string) (err error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return ErrClientKey
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrClientKey
	}
	if err = pem.Encode(file, &pem.Block{Type: pemType, Bytes: der}); err == nil {
		err = file.Sync()
	}
	if closed := file.Close(); err != nil || closed != nil {
		_ = os.Remove(path) // Created just above, and incomplete.
		return ErrClientKey
	}
	return nil
}

// PublicKeys returns the set to register with Identity. It holds public keys
// only. Name the old and the new key while replacing one.
func PublicKeys(keys ...*ClientKey) ([]byte, error) {
	if len(keys) < 1 || len(keys) > 2 || len(keys) == 2 && keys[0].public.KeyID == keys[1].public.KeyID {
		return nil, ErrClientKey
	}
	var set jose.JSONWebKeySet
	for _, key := range keys {
		set.Keys = append(set.Keys, key.public)
	}
	return json.MarshalIndent(set, "", "  ")
}

// String keeps the private half out of logs.
func (k *ClientKey) String() string { return "ClientKey(" + k.public.KeyID + ")" }

// GoString does the same for %#v.
func (k *ClientKey) GoString() string { return k.String() }

// Proof returns one signed statement for a program that cannot sign by itself. It
// works once, only at this issuer, for at most MaxAssertionLifetime. Send it at
// once and never store it.
func (k *ClientKey) Proof(clientID, issuer string) (string, error) {
	at, err := url.Parse(issuer)
	if clientID == "" || err != nil || at.Scheme != "https" || at.Host == "" || at.User != nil || at.RawQuery != "" || at.Fragment != "" {
		return "", ErrClientKey
	}
	return k.assertion(clientID, issuer, time.Now())
}

// SignIn adds a new Proof to a form for one of the issuer's own endpoints, such
// as token or revocation, and removes any shared secret. Call it again for each
// request.
//
// Take clientID and issuer from the host's configuration, never from a request.
func (k *ClientKey) SignIn(form url.Values, clientID, issuer string) error {
	if k == nil || k.signer == nil || form == nil {
		return ErrClientKey
	}
	proof, err := k.Proof(clientID, issuer)
	if err != nil {
		return ErrClientKey
	}
	attach(form, clientID, proof)
	return nil
}

func attach(form url.Values, clientID, proof string) {
	form.Del("client_secret")
	form.Set("client_id", clientID)
	form.Set("client_assertion_type", assertionType)
	form.Set("client_assertion", proof)
}

// assertion proves once, to one issuer, that this service holds the key.
func (k *ClientKey) assertion(clientID, issuer string, now time.Time) (string, error) {
	return jwt.Signed(k.signer).Claims(jwt.Claims{
		Issuer: clientID, Subject: clientID, Audience: jwt.Audience{issuer}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(MaxAssertionLifetime)),
	}).Serialize()
}
