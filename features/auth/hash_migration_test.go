package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/newsand/janus/internal/config"
	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/models"
)

func hashLimits(t *testing.T, slots int, wait time.Duration) {
	t.Helper()
	models.SetPasswordHashLimits(slots, wait)
	t.Cleanup(func() { models.SetPasswordHashLimits(4, 2*time.Second) })
}

func postAuthJSON(router http.Handler, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBuffer(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestLoginRehashesLegacyBcryptToArgon2id(t *testing.T) {
	setupTestDB(t)
	config.Load()
	hashLimits(t, 4, 2*time.Second)
	router := setupTestRouter()
	user := createTestUser(t, "legacy-rehash@example.com", "password123") // bcrypt seed

	w := postAuthJSON(router, "/v1/auth/login", map[string]string{"email": user.Email, "password": "password123"})
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	var reloaded models.User
	db.DB().First(&reloaded, "id = ?", user.ID)
	if reloaded.PasswordHash == nil || !strings.HasPrefix(*reloaded.PasswordHash, "$argon2id$") {
		t.Fatalf("expected argon2id hash after login, got %v", reloaded.PasswordHash)
	}

	// The migrated hash keeps working.
	if w := postAuthJSON(router, "/v1/auth/login", map[string]string{"email": user.Email, "password": "password123"}); w.Code != http.StatusOK {
		t.Fatalf("second login: %d %s", w.Code, w.Body.String())
	}
}

func TestLoginWrongPasswordDoesNotRehash(t *testing.T) {
	setupTestDB(t)
	config.Load()
	hashLimits(t, 4, 2*time.Second)
	router := setupTestRouter()
	user := createTestUser(t, "legacy-wrong@example.com", "password123")
	before := *user.PasswordHash

	w := postAuthJSON(router, "/v1/auth/login", map[string]string{"email": user.Email, "password": "wrong-password"})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	var reloaded models.User
	db.DB().First(&reloaded, "id = ?", user.ID)
	if *reloaded.PasswordHash != before {
		t.Fatalf("hash changed after a failed login")
	}
}

func TestLoginBusyLimiterIs503AndDoesNotCountTowardLockout(t *testing.T) {
	setupTestDB(t)
	cfg := config.Load()
	oldThreshold := cfg.LockoutThreshold
	cfg.LockoutThreshold = 1
	t.Cleanup(func() { cfg.LockoutThreshold = oldThreshold })
	router := setupTestRouter()
	user := createTestUser(t, "busy-login@example.com", "password123")

	hashLimits(t, 0, time.Millisecond)
	for _, email := range []string{user.Email, "nobody-busy@example.com"} {
		w := postAuthJSON(router, "/v1/auth/login", map[string]string{"email": email, "password": "wrong-password"})
		if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"server busy"}` {
			t.Fatalf("%s: want 503 server busy, got %d %s", email, w.Code, w.Body.String())
		}
		if w.Header().Get("Retry-After") != "1" {
			t.Fatalf("missing Retry-After: %v", w.Header())
		}
	}

	// With threshold 1, a counted failure would have locked the email.
	models.SetPasswordHashLimits(4, 2*time.Second)
	if w := postAuthJSON(router, "/v1/auth/login", map[string]string{"email": user.Email, "password": "password123"}); w.Code != http.StatusOK {
		t.Fatalf("login after busy: %d %s", w.Code, w.Body.String())
	}
}

func TestRefreshAcceptsLegacySHA256TokenAndIssuesBLAKE3(t *testing.T) {
	setupTestDB(t)
	config.Load()
	router := setupTestRouter()
	user := createTestUser(t, "legacy-refresh@example.com", "password123")

	raw := models.GenerateOpaqueToken()
	legacy := models.RefreshToken{
		UserID:    user.ID,
		TokenHash: models.LegacyHashToken(raw),
		FamilyID:  uuid.New().String(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := db.DB().Create(&legacy).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}

	w := postAuthJSON(router, "/v1/auth/refresh", map[string]string{"refresh_token": raw})
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	next, _ := resp["refresh_token"].(string)
	var count int64
	db.DB().Model(&models.RefreshToken{}).Where("token_hash = ?", models.HashToken(next)).Count(&count)
	if count != 1 {
		t.Fatalf("new refresh token must be stored as BLAKE3")
	}
}
