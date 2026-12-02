package apikeys

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/logger"
	"github.com/newsand/janus/internal/models"
	"gorm.io/gorm"
)

type VerifyAPIKeyRequest struct {
	Key      *string `json:"key" binding:"required"`
	Audience *string `json:"audience" binding:"required"`
}

type VerifyAPIKeyResponse struct {
	Valid       bool   `json:"valid"`
	KeyID       string `json:"key_id"`
	OwnerUserID string `json:"owner_user_id"`
	Audience    string `json:"audience"`
}

type verifiedAPIKey struct {
	ID          string
	OwnerUserID string
	Audience    string
	ExpiresAt   *time.Time
	RevokedAt   *time.Time
	DisabledAt  *time.Time
	KeyHash     string
}

// errInvalidAPIKey is the single 401 for every invalid reason, so callers
// cannot tell unknown, revoked, expired, disabled-owner or wrong-audience apart.
var errInvalidAPIKey = errors.New("invalid api key")

// VerifyAPIKey handles POST /v1/api-keys/verify (service key). Read-only,
// except the one-time upgrade of a valid legacy SHA-256 key to BLAKE3.
// Errors: 401 invalid api key (unknown, no jns_ prefix, revoked, expired,
// owner disabled, audience mismatch — identical body) · 400 invalid request
// (malformed body, key or audience missing) · 401 from ServiceKeyAuth.
func VerifyAPIKey(c *gin.Context) {
	var req VerifyAPIKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	key, err := findValidAPIKey(*req.Key, *req.Audience)
	if errors.Is(err, errInvalidAPIKey) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": errInvalidAPIKey.Error()})
		return
	}
	if err != nil {
		logger.Error("Failed to verify api key: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}

	c.JSON(http.StatusOK, VerifyAPIKeyResponse{
		Valid:       true,
		KeyID:       key.ID,
		OwnerUserID: key.OwnerUserID,
		Audience:    key.Audience,
	})
}

func findValidAPIKey(rawKey, audience string) (*verifiedAPIKey, error) {
	if !strings.HasPrefix(rawKey, rawKeyPrefix) {
		return nil, errInvalidAPIKey
	}

	var key verifiedAPIKey
	err := db.DB().Model(&models.APIKey{}).
		Select("api_keys.id, api_keys.owner_user_id, api_keys.audience, api_keys.expires_at, api_keys.revoked_at, api_keys.key_hash, users.disabled_at").
		Joins("JOIN users ON users.id = api_keys.owner_user_id").
		Where("api_keys.key_hash IN ?", models.TokenHashCandidates(rawKey)).
		Take(&key).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errInvalidAPIKey
	}
	if err != nil {
		return nil, err
	}

	if key.RevokedAt != nil || key.DisabledAt != nil || key.Audience != audience ||
		(key.ExpiresAt != nil && !key.ExpiresAt.After(time.Now())) {
		return nil, errInvalidAPIKey
	}
	if current := models.HashToken(rawKey); key.KeyHash != current {
		upgradeLegacyKeyHash(key.ID, key.KeyHash, current)
	}
	return &key, nil
}

// upgradeLegacyKeyHash rewrites a valid key matched by its legacy SHA-256 hash
// as BLAKE3, once (conditional on the old hash). A failure is only logged: the
// key stays valid through the legacy lookup.
func upgradeLegacyKeyHash(id, legacyHash, current string) {
	err := db.DB().Model(&models.APIKey{}).
		Where("id = ? AND key_hash = ?", id, legacyHash).
		Updates(map[string]interface{}{"key_hash": current, "hash_alg": models.HashAlgBLAKE3}).Error
	if err != nil {
		logger.Warn("API key %s hash upgrade failed: %v", id, err)
	}
}
