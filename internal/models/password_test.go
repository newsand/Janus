package models

import (
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func withLimits(t *testing.T, slots int, wait time.Duration) {
	t.Helper()
	SetPasswordHashLimits(slots, wait)
	t.Cleanup(func() { SetPasswordHashLimits(4, 2*time.Second) })
}

func TestHashPasswordWritesArgon2idPHC(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected PHC prefix: %s", h)
	}
	if h2, _ := HashPassword("correct horse"); h2 == h {
		t.Fatalf("two hashes of the same password must differ (random salt)")
	}
	ok, rehash, err := CheckPassword(h, "correct horse")
	if err != nil || !ok || rehash {
		t.Fatalf("check right password: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, _ := CheckPassword(h, "wrong horse"); ok {
		t.Fatalf("wrong password matched")
	}
}

func TestCheckPasswordLegacyBcryptNeedsRehash(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	b, _ := bcrypt.GenerateFromPassword([]byte("password123"), bcrypt.MinCost)
	ok, rehash, err := CheckPassword(string(b), "password123")
	if err != nil || !ok || !rehash {
		t.Fatalf("legacy right password: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, rehash, _ := CheckPassword(string(b), "nope12345"); ok || rehash {
		t.Fatalf("legacy wrong password: ok=%v rehash=%v", ok, rehash)
	}
}

func TestCheckPasswordLongPasswordAgainstBcryptIsMismatch(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	b, _ := bcrypt.GenerateFromPassword([]byte("password123"), bcrypt.MinCost)
	ok, _, err := CheckPassword(string(b), strings.Repeat("x", 100))
	if ok || err != nil {
		t.Fatalf("over-72-byte password vs bcrypt: ok=%v err=%v", ok, err)
	}
	// Argon2id has no 72-byte cap.
	long := strings.Repeat("y", 200)
	h, _ := HashPassword(long)
	if ok, _, _ := CheckPassword(h, long); !ok {
		t.Fatalf("long password must round-trip with argon2id")
	}
}

func TestCheckPasswordOlderArgonParamsNeedRehash(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	salt := []byte("0123456789abcdef")
	key := argonKey("pw-older-params", salt, 1, 8*1024, 1, 32)
	old := argonPHC(salt, key, 8*1024, 1, 1)
	ok, rehash, err := CheckPassword(old, "pw-older-params")
	if err != nil || !ok || !rehash {
		t.Fatalf("older params: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

func TestCheckPasswordUnknownOrBrokenFormatIsMismatch(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	for _, h := range []string{"plaintext", "$argon2id$v=19$m=x$bad", "$argon2id$v=19$m=19456,t=2,p=1$!!$!!", ""} {
		if ok, _, err := CheckPassword(h, "plaintext"); ok || err != nil {
			t.Fatalf("hash %q: ok=%v err=%v", h, ok, err)
		}
	}
}

func TestPasswordHashLimiterBusy(t *testing.T) {
	withLimits(t, 0, time.Millisecond)
	if _, err := HashPassword("whatever1"); !errors.Is(err, ErrPasswordHashBusy) {
		t.Fatalf("HashPassword: want ErrPasswordHashBusy, got %v", err)
	}
	if _, _, err := CheckPassword(DummyPasswordHash(), "whatever1"); !errors.Is(err, ErrPasswordHashBusy) {
		t.Fatalf("CheckPassword: want ErrPasswordHashBusy, got %v", err)
	}
}

func TestDummyPasswordHashIsCurrentArgon(t *testing.T) {
	withLimits(t, 4, 2*time.Second)
	d := DummyPasswordHash()
	if !strings.HasPrefix(d, "$argon2id$v=19$m=19456,t=2,p=1$") || d != DummyPasswordHash() {
		t.Fatalf("dummy hash must be a stable current-params argon2id hash: %s", d)
	}
}

func TestHashTokenIsBLAKE3(t *testing.T) {
	// Official BLAKE3 test vector for the empty input.
	const emptyBLAKE3 = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
	if got := HashToken(""); got != emptyBLAKE3 {
		t.Fatalf("HashToken(\"\") = %s, want %s", got, emptyBLAKE3)
	}
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := LegacyHashToken(""); got != emptySHA256 {
		t.Fatalf("LegacyHashToken(\"\") = %s", got)
	}
	c := TokenHashCandidates("tok")
	if len(c) != 2 || c[0] != HashToken("tok") || c[1] != LegacyHashToken("tok") || c[0] == c[1] {
		t.Fatalf("unexpected candidates %v", c)
	}
}
