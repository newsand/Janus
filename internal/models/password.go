package models

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/newsand/janus/internal/config"
	"github.com/newsand/janus/internal/logger"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Argon2id parameters (OWASP minimum). Never lower them; raising them is safe
// because CheckPassword reads the parameters back from each stored hash and
// flags older ones for rehash.
const (
	argonMemoryKiB uint32 = 19 * 1024
	argonTime      uint32 = 2
	argonThreads   uint8  = 1
	argonSaltLen          = 16
	argonKeyLen    uint32 = 32
)

// ErrPasswordHashBusy means no password-hash slot freed up within
// PASSWORD_HASH_WAIT. Handlers answer 503 server busy.
var ErrPasswordHashBusy = errors.New("password hash busy")

var b64 = base64.RawStdEncoding

type hashLimiter struct {
	slots chan struct{}
	wait  time.Duration
}

var (
	limiter     atomic.Pointer[hashLimiter]
	limiterOnce sync.Once
)

func newHashLimiter(n int, wait time.Duration) *hashLimiter {
	if n < 0 {
		n = 0
	}
	return &hashLimiter{slots: make(chan struct{}, n), wait: wait}
}

// SetPasswordHashLimits replaces the process-wide limiter. Tests use it; the
// server relies on the lazy default from config.
func SetPasswordHashLimits(slots int, wait time.Duration) {
	limiterOnce.Do(func() {})
	limiter.Store(newHashLimiter(slots, wait))
}

func currentLimiter() *hashLimiter {
	limiterOnce.Do(func() {
		limiter.Store(newHashLimiter(config.PasswordHashConcurrency(), config.PasswordHashWait()))
	})
	return limiter.Load()
}

// withHashSlot runs fn while holding one limiter slot, or returns
// ErrPasswordHashBusy when none frees up in time.
func withHashSlot(fn func()) error {
	l := currentLimiter()
	timer := time.NewTimer(l.wait)
	defer timer.Stop()
	select {
	case l.slots <- struct{}{}:
	case <-timer.C:
		return ErrPasswordHashBusy
	}
	defer func() { <-l.slots }()
	fn()
	return nil
}

func argonPHC(salt, key []byte, mem, t uint32, p uint8) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, mem, t, p, b64.EncodeToString(salt), b64.EncodeToString(key))
}

func argonKey(password string, salt []byte, t, mem uint32, p uint8, keyLen uint32) []byte {
	return argon2.IDKey([]byte(password), salt, t, mem, p, keyLen)
}

func newArgonHash(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argonKey(password, salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	return argonPHC(salt, key, argonMemoryKiB, argonTime, argonThreads), nil
}

// HashPassword returns an Argon2id PHC string for password. It is the only
// way Janus writes a password hash.
func HashPassword(password string) (string, error) {
	var (
		hash    string
		hashErr error
	)
	if err := withHashSlot(func() { hash, hashErr = newArgonHash(password) }); err != nil {
		return "", err
	}
	return hash, hashErr
}

type argonParams struct {
	mem  uint32
	t    uint32
	p    uint8
	salt []byte
	key  []byte
}

// parseArgonPHC parses "$argon2id$v=19$m=..,t=..,p=..$<salt>$<key>".
func parseArgonPHC(encoded string) (argonParams, bool) {
	var ap argonParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return ap, false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return ap, false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &ap.mem, &ap.t, &ap.p); err != nil {
		return ap, false
	}
	if ap.mem == 0 || ap.t == 0 || ap.p == 0 {
		return ap, false
	}
	var err error
	if ap.salt, err = b64.DecodeString(parts[4]); err != nil || len(ap.salt) == 0 {
		return ap, false
	}
	if ap.key, err = b64.DecodeString(parts[5]); err != nil || len(ap.key) == 0 {
		return ap, false
	}
	return ap, true
}

func isBcrypt(hash string) bool {
	return strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$")
}

// checkUnlimited compares without taking a limiter slot.
func checkUnlimited(hash, password string) (ok, needsRehash bool) {
	switch {
	case strings.HasPrefix(hash, "$argon2id$"):
		ap, valid := parseArgonPHC(hash)
		if !valid {
			logger.Warn("Unparseable argon2id password hash")
			return false, false
		}
		got := argonKey(password, ap.salt, ap.t, ap.mem, ap.p, uint32(len(ap.key)))
		ok = subtle.ConstantTimeCompare(got, ap.key) == 1
		stale := ap.mem != argonMemoryKiB || ap.t != argonTime || ap.p != argonThreads || uint32(len(ap.key)) != argonKeyLen
		return ok, ok && stale
	case isBcrypt(hash):
		// Legacy, verify-only. Any error (mismatch, >72-byte password,
		// malformed hash) is a mismatch, never a 500.
		ok = bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
		return ok, ok
	default:
		logger.Warn("Password hash with unknown format")
		return false, false
	}
}

// CheckPassword reports whether password matches hash (Argon2id, or legacy
// bcrypt) and whether a correct password should be rehashed with the current
// parameters. err is ErrPasswordHashBusy when the limiter is full.
func CheckPassword(hash, password string) (ok, needsRehash bool, err error) {
	err = withHashSlot(func() { ok, needsRehash = checkUnlimited(hash, password) })
	return ok, needsRehash, err
}

var (
	dummyHashOnce sync.Once
	dummyHash     string
)

// DummyPasswordHash is an Argon2id hash with the current parameters that no
// password matches, computed once. Login checks against it when there is no
// real hash so every failure path costs the same.
func DummyPasswordHash() string {
	dummyHashOnce.Do(func() {
		h, err := newArgonHash(GenerateOpaqueToken())
		if err != nil {
			panic("dummy password hash: " + err.Error())
		}
		dummyHash = h
	})
	return dummyHash
}
