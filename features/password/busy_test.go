package password

import (
	"net/http"
	"testing"
	"time"

	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/models"
)

func TestResetBusyLimiterIs503AndKeepsToken(t *testing.T) {
	router := setupPasswordTest(t)
	user := createPasswordTestUser(t, "busy-reset@example.com", false)
	rt := createRecoverToken(t, user.ID, "busy-plain-token", time.Now().Add(time.Hour), nil)

	models.SetPasswordHashLimits(0, time.Millisecond)
	t.Cleanup(func() { models.SetPasswordHashLimits(4, 2*time.Second) })

	w := postJSON(t, router, RESET_PATH, map[string]string{"token": "busy-plain-token", "new_password": NEW_PASSWORD})
	assertResponse(t, w, http.StatusServiceUnavailable, `{"error":"server busy"}`)
	if w.Header().Get("Retry-After") != "1" {
		t.Fatalf("missing Retry-After")
	}
	var reloaded models.RecoverToken
	db.DB().First(&reloaded, "id = ?", rt.ID)
	if reloaded.UsedAt != nil {
		t.Fatalf("token consumed on 503")
	}

	models.SetPasswordHashLimits(4, 2*time.Second)
	w = postJSON(t, router, RESET_PATH, map[string]string{"token": "busy-plain-token", "new_password": NEW_PASSWORD})
	assertResponse(t, w, http.StatusOK, RESET_OK_BODY)
	if !passwordMatches(t, user.ID, NEW_PASSWORD) {
		t.Fatalf("retry after 503 must set the password")
	}
}
