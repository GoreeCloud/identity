// Package credential implements password records for the future account store.
// It has no network endpoints and does not provide authentication sessions.
package credential

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"golang.org/x/crypto/argon2"
)

const memory uint32 = 64 * 1024
const iterations uint32 = 3
const parallelism uint8 = 1
const saltLength = 16
const keyLength = 32
const scheme = "argon2id-v1"

type Record struct {
	Scheme string
	Salt   []byte
	Digest []byte
}

func Hash(password []byte) (Record, error) {
	if len(password) < 15 || len(password) > 1024 {
		return Record{}, errors.New("password length outside supported range")
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return Record{}, err
	}
	return Record{scheme, salt, argon2.IDKey(password, salt, iterations, memory, parallelism, keyLength)}, nil
}
func Verify(password []byte, r Record) bool {
	if len(password) == 0 || len(password) > 1024 || r.Scheme != scheme || len(r.Salt) != saltLength || len(r.Digest) != keyLength {
		return false
	}
	candidate := argon2.IDKey(password, r.Salt, iterations, memory, parallelism, keyLength)
	defer clear(candidate)
	return subtle.ConstantTimeCompare(candidate, r.Digest) == 1
}
