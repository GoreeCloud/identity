// SPDX-License-Identifier: Apache-2.0

// Command check-signed-client drives this module from tools/signed_client_fixture.py.
//
// Test use only. It reads one JSON configuration line, then one request a line.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

type config struct {
	Issuer   string                            `json:"issuer"`
	Audience string                            `json:"audience"`
	Key      string                            `json:"key"`
	Callers  map[string]accesstoken.CallerType `json:"callers"`
	CAFile   string                            `json:"caFile"`
}

type request struct {
	Token    string `json:"token"`
	Scope    string `json:"scope"`
	Forwards string `json:"forwards"`
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 64*1024)
	out := json.NewEncoder(os.Stdout)
	verifier, err := connect(in)
	_ = out.Encode(map[string]any{"ready": err == nil})
	if err != nil {
		os.Exit(1)
	}
	for in.Scan() {
		var r request
		if json.Unmarshal(in.Bytes(), &r) != nil {
			os.Exit(1)
		}
		_ = out.Encode(answer(verifier, r))
	}
}

func connect(in *bufio.Scanner) (*accesstoken.Verifier, error) {
	var c config
	if !in.Scan() || json.Unmarshal(in.Bytes(), &c) != nil {
		return nil, accesstoken.ErrConfiguration
	}
	ca, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, accesstoken.ErrConfiguration
	}
	key, err := accesstoken.LoadClientKey(c.Key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return accesstoken.Connect(ctx, accesstoken.Config{Issuer: c.Issuer, Audience: c.Audience, Key: key, Callers: c.Callers, RootCAs: roots})
}

// answer checks a token online, or exchanges it when forwards is set.
func answer(v *accesstoken.Verifier, r request) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if r.Forwards != "" {
		swap, err := v.Exchange(r.Scope, r.Forwards)
		if err != nil {
			return refused(err)
		}
		token, err := swap.Token(ctx, r.Token)
		if err != nil {
			return refused(err)
		}
		return map[string]any{"ok": true, "token": token}
	}
	caller, err := v.VerifyOnline(ctx, r.Token, r.Scope)
	if err != nil {
		return refused(err)
	}
	return map[string]any{"ok": true, "subject": caller.Subject, "client": caller.ClientID, "type": caller.CallerType}
}

func refused(err error) map[string]any {
	var denied *accesstoken.Denied
	if errors.As(err, &denied) {
		return map[string]any{"ok": false, "code": denied.Code, "reason": denied.Reason}
	}
	return map[string]any{"ok": false, "code": "configuration"}
}
