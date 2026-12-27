// Package auth contains password hashing, token and HMAC primitives.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are Argon2id cost parameters.
type Params struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
	KeyLen  uint32
	SaltLen uint32
}

// DefaultParams returns the report-recommended Argon2id parameters.
func DefaultParams() Params {
	return Params{Time: 3, Memory: 64 * 1024, Threads: 4, KeyLen: 32, SaltLen: 16}
}

func (p Params) validate() error {
	if p.Time < 1 || p.Time > 10 {
		return errors.New("auth: argon2 time out of range")
	}
	if p.Memory < 1024 || p.Memory > 1024*1024 {
		return errors.New("auth: argon2 memory out of range (KiB)")
	}
	if p.Threads < 1 || p.Threads > 16 {
		return errors.New("auth: argon2 threads out of range")
	}
	if p.KeyLen < 16 || p.KeyLen > 64 {
		return errors.New("auth: argon2 key length out of range")
	}
	if p.SaltLen < 16 || p.SaltLen > 64 {
		return errors.New("auth: argon2 salt length out of range")
	}
	return nil
}

var b64 = base64.RawStdEncoding

// HashPassword derives an Argon2id hash and returns a standard encoded string:
// $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
func HashPassword(password string, p *Params) (string, error) {
	if password == "" {
		return "", errors.New("auth: empty password")
	}
	var params Params
	if p == nil {
		params = DefaultParams()
	} else {
		params = *p
	}
	if err := params.validate(); err != nil {
		return "", err
	}
	salt := make([]byte, params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		params.Memory, params.Time, params.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

type parsedHash struct {
	params Params
	salt   []byte
	key    []byte
}

func parseHash(encoded string) (*parsedHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return nil, errors.New("auth: unsupported or malformed hash")
	}
	var p Params
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return nil, errors.New("auth: malformed hash parameters")
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return nil, errors.New("auth: malformed hash parameters")
		}
		switch pair[0] {
		case "m":
			p.Memory = uint32(v)
		case "t":
			p.Time = uint32(v)
		case "p":
			if v > 255 {
				return nil, errors.New("auth: malformed threads")
			}
			p.Threads = uint8(v)
		default:
			return nil, errors.New("auth: unknown hash parameter")
		}
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil {
		return nil, errors.New("auth: malformed salt")
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil {
		return nil, errors.New("auth: malformed hash")
	}
	p.SaltLen = uint32(len(salt))
	p.KeyLen = uint32(len(key))
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &parsedHash{params: p, salt: salt, key: key}, nil
}

// VerifyPassword checks password against an encoded Argon2id hash. Returned
// error is non-nil only for malformed hash parameters.
func VerifyPassword(password, encoded string) (bool, error) {
	h, err := parseHash(encoded)
	if err != nil {
		return false, err
	}
	key := argon2.IDKey([]byte(password), h.salt, h.params.Time, h.params.Memory, h.params.Threads, h.params.KeyLen)
	return subtle.ConstantTimeCompare(key, h.key) == 1, nil
}
