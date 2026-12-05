package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"time"
)

// ContainersRead is a server-internal policy input, not a client request.
// The authentication layer must validate the token, derive the session,
// load current authoritative grants and bind the host/resource independently.
// No signature, token, credential, login or enrollment is verified here.
type ContainersRead struct {
	Session, Subject, Client, Issuer, Audience string
	Host, Kind, Resource, Request              string
	NotBefore, Expires                         time.Time
	Active, Revoked                            bool
	Grants                                     []Grant
}

// ContainersTargetPolicy fixes the expected issuer, audience and client
// using trusted server configuration, never values supplied by the caller.
type ContainersTargetPolicy struct {
	Issuer, Audience, Client string
}

const ContainersHostInventory = "host-inventory"
const ContainersNativeSession = "native-session"
const ContainersReadAction = "containers.read"

var containerID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
var errContainersDenied = errors.New("containers observation denied")

// ContainersResource makes distinct exact-grant keys for the two scopes.
// Hashing a domain-separated, delimiter-safe tuple keeps the existing
// policy identifier length limit without collisions from concatenation.
// The digest is an opaque grant key, not encryption or proof of identity.
func ContainersResource(host, kind, resource string) (string, error) {
	if !containerID.MatchString(host) ||
		!((kind == ContainersHostInventory && resource == "") ||
			(kind == ContainersNativeSession && containerID.MatchString(resource))) {
		return "", errContainersDenied
	}
	d := sha256.Sum256([]byte("goreecloud.identity.containers.read.v1\x00" + host + "\x00" + kind + "\x00" + resource))
	return "containers:" + hex.EncodeToString(d[:]), nil
}

// EvaluateContainersRead is a narrow policy primitive. A real provider must
// authenticate, check revocation against durable state, validate issuer and
// audience and fetch policy on each call. No authorization is inferred
// from a successfully parsed claim or client-supplied Active flag.
func EvaluateContainersRead(cfg ContainersTargetPolicy, r ContainersRead) (Decision, error) {
	return evaluateContainersReadAt(cfg, r, time.Now())
}

func evaluateContainersReadAt(cfg ContainersTargetPolicy, r ContainersRead, now time.Time) (Decision, error) {
	return evaluateObservationReadAt(cfg, r, now, ContainersResource, ContainersReadAction)
}

func evaluateObservationReadAt(cfg ContainersTargetPolicy, r ContainersRead, now time.Time, resourceKey func(string, string, string) (string, error), action string) (Decision, error) {
	fail := func() (Decision, error) { return Decision{false, "observation_denied"}, errContainersDenied }
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.Client == "" ||
		len(cfg.Issuer) > 512 || len(cfg.Audience) > 128 || len(cfg.Client) > 128 ||
		r.Issuer != cfg.Issuer || r.Audience != cfg.Audience || r.Client != cfg.Client ||
		!containerID.MatchString(r.Session) || !containerID.MatchString(r.Request) ||
		!valid(r.Subject) || !r.Active || r.Revoked ||
		r.NotBefore.IsZero() || r.Expires.IsZero() || r.NotBefore.After(now) || !r.Expires.After(now) ||
		!r.Expires.After(r.NotBefore) {
		return fail()
	}
	target, e := resourceKey(r.Host, r.Kind, r.Resource)
	if e != nil {
		return fail()
	}
	d, e := Evaluate(Request{Subject: r.Subject, Resource: target, Action: action, Active: true, Grants: r.Grants})
	if e != nil || !d.Allowed {
		return fail()
	}
	return Decision{true, "explicit_allow"}, nil
}
