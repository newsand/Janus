package apikeys

import (
	"net/http"
	"testing"

	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/models"
)

func TestVerifyLegacySHA256KeyIsUpgradedToBLAKE3(t *testing.T) {
	setupTestDB(t)
	owner := createTestUser(t, "legacy-key@example.com", false)
	raw := newVerifyRawKey()
	key := &models.APIKey{
		OwnerUserID:  owner.ID,
		Audience:     "crazy",
		AudienceType: "text",
		KeyHash:      models.LegacyHashToken(raw),
		HashAlg:      models.HashAlgSHA256,
	}
	if err := db.DB().Create(key).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}

	for i := 0; i < 2; i++ {
		w := postVerifyAPIKey(t, verifyBody(t, raw, "crazy"), "Bearer "+TEST_SERVICE_KEY)
		if w.Code != http.StatusOK {
			t.Fatalf("verify #%d: %d %s", i+1, w.Code, w.Body.String())
		}
		var reloaded models.APIKey
		db.DB().First(&reloaded, "id = ?", key.ID)
		if reloaded.KeyHash != models.HashToken(raw) || reloaded.HashAlg != models.HashAlgBLAKE3 {
			t.Fatalf("verify #%d: want blake3 row, got alg=%s", i+1, reloaded.HashAlg)
		}
	}
}

func TestCreateAPIKeyStoresBLAKE3(t *testing.T) {
	setupTestDB(t)
	owner := createTestUser(t, "new-key@example.com", false)
	w, _ := postCreateAPIKey(t, createBody(t, map[string]any{"owner_user_id": owner.ID, "audience": "crazy"}), "Bearer "+TEST_SERVICE_KEY)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var k models.APIKey
	db.DB().First(&k, "owner_user_id = ?", owner.ID)
	if k.HashAlg != models.HashAlgBLAKE3 {
		t.Fatalf("new key hash_alg = %q, want blake3", k.HashAlg)
	}
}
