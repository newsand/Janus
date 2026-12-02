package users

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/newsand/janus/internal/config"
	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/models"
)

func busyLimiter(t *testing.T) {
	t.Helper()
	models.SetPasswordHashLimits(0, time.Millisecond)
	t.Cleanup(func() { models.SetPasswordHashLimits(4, 2*time.Second) })
}

func postUsersJSON(router http.Handler, path string, payload any, serviceKey string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	if serviceKey != "" {
		req.Header.Set("Authorization", "Bearer "+serviceKey)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func assertBusy(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"server busy"}` || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("want 503 server busy + Retry-After, got %d %s %v", w.Code, w.Body.String(), w.Header())
	}
}

func TestCreateUserWithPasswordBusyIs503AndWritesNothing(t *testing.T) {
	setupTestDB(t)
	cfg := config.Load()
	cfg.ServiceKeys = []string{"test-service-key"}
	router := setupTestRouter()
	busyLimiter(t)

	w := postUsersJSON(router, "/v1/users", map[string]any{"email": "busy-create@example.com", "nome": "Busy", "password": "password123"}, "test-service-key")
	assertBusy(t, w)
	var n int64
	db.DB().Model(&models.User{}).Where("email = ?", "busy-create@example.com").Count(&n)
	if n != 0 {
		t.Fatalf("user created on 503")
	}

	// Without a password nothing is hashed, so the limiter does not apply.
	w = postUsersJSON(router, "/v1/users", map[string]any{"email": "busy-nopw@example.com", "nome": "NoPw"}, "test-service-key")
	if w.Code != http.StatusCreated {
		t.Fatalf("create without password: %d %s", w.Code, w.Body.String())
	}
}

func TestCreateUserStoresArgon2id(t *testing.T) {
	setupTestDB(t)
	cfg := config.Load()
	cfg.ServiceKeys = []string{"test-service-key"}
	router := setupTestRouter()

	w := postUsersJSON(router, "/v1/users", map[string]any{"email": "argon-create@example.com", "nome": "Argon", "password": "password123"}, "test-service-key")
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var u models.User
	db.DB().First(&u, "email = ?", "argon-create@example.com")
	if ok, rehash, err := models.CheckPassword(*u.PasswordHash, "password123"); !ok || rehash || err != nil {
		t.Fatalf("stored hash must be current argon2id: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
}

func TestAcceptInviteBusyIs503AndKeepsInvite(t *testing.T) {
	setupTestDB(t)
	config.Load()
	router := setupTestRouter()
	invite := &models.Invite{Email: "busy-invite@example.com", TokenHash: models.HashToken("busy-invite-token"), ExpiresAt: time.Now().Add(time.Hour)}
	db.DB().Create(invite)
	busyLimiter(t)

	w := postUsersJSON(router, "/v1/invites/accept", map[string]string{"token": "busy-invite-token", "password": "password123"}, "")
	assertBusy(t, w)
	var reloaded models.Invite
	db.DB().First(&reloaded, "id = ?", invite.ID)
	if reloaded.UsedAt != nil {
		t.Fatalf("invite consumed on 503")
	}
}

func TestAcceptInviteFindsLegacySHA256Token(t *testing.T) {
	setupTestDB(t)
	config.Load()
	router := setupTestRouter()
	invite := &models.Invite{Email: "legacy-invite@example.com", TokenHash: models.LegacyHashToken("legacy-invite-token"), ExpiresAt: time.Now().Add(time.Hour)}
	db.DB().Create(invite)

	w := postUsersJSON(router, "/v1/invites/accept", map[string]string{"token": "legacy-invite-token", "password": "password123"}, "")
	if w.Code != http.StatusOK {
		t.Fatalf("accept legacy invite: %d %s", w.Code, w.Body.String())
	}
}
