package users

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/newsand/janus/internal/config"
	"github.com/newsand/janus/internal/db"
	"github.com/newsand/janus/internal/logger"
	"github.com/newsand/janus/internal/mailer"
	"github.com/newsand/janus/internal/middleware"
	"github.com/newsand/janus/internal/models"
	"gorm.io/gorm"
)

var g_CPFPattern = regexp.MustCompile(`^(\d{11}|\d{3}\.\d{3}\.\d{3}-\d{2})$`)

func validCPF(p_CPF *string) bool {
	if p_CPF == nil {
		return true
	}
	trimmed := strings.TrimSpace(*p_CPF)
	if trimmed == "" {
		return true
	}
	return g_CPFPattern.MatchString(trimmed)
}

func RegisterRoutes(r *gin.RouterGroup) {
	users := r.Group("/users")
	users.Use(middleware.ServiceKeyAuth())
	{
		users.POST("", CreateUser)
		users.GET("", ListUsers)
		users.GET("/:id", GetUser)
		users.PATCH("/:id", UpdateUser)
	}

	invites := r.Group("/invites")
	{
		invites.POST("", middleware.ServiceKeyAuth(), CreateInvite)
		invites.POST("/accept", middleware.RateLimit(), AcceptInvite)
	}
}

func findUserOr404(c *gin.Context, id string) (models.User, bool) {
	var user models.User
	if err := db.DB().First(&user, "id = ?", id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return user, false
	}
	return user, true
}

// HashPasswordOrRespond hashes password with models.HashPassword. On failure
// it writes the response (503 server busy when the limiter is full, else 500)
// and returns false. Used by CreateUser, AcceptInvite and password.Reset.
func HashPasswordOrRespond(c *gin.Context, password string) (string, bool) {
	hash, err := models.HashPassword(password)
	if errors.Is(err, models.ErrPasswordHashBusy) {
		middleware.RespondServerBusy(c)
		return "", false
	}
	if err != nil {
		logger.Error("Failed to hash password: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return "", false
	}
	return hash, true
}

// FindUsableToken loads into dst the single-use token row whose hash matches
// rawToken. A missing row and a spent one (isSpent, evaluated only after the
// row loads) both answer the same 401 so callers cannot tell them apart.
func FindUsableToken(c *gin.Context, rawToken string, dst interface{}, isSpent func() bool, invalidMsg string) bool {
	err := db.DB().Where("token_hash IN ?", models.TokenHashCandidates(rawToken)).First(dst).Error
	if err != nil || isSpent() {
		c.JSON(http.StatusUnauthorized, gin.H{"error": invalidMsg})
		return false
	}
	return true
}

type CreateUserRequest struct {
	Email    string  `json:"email" binding:"required,email"`
	Nome     string  `json:"nome" binding:"required"`
	Password *string `json:"password"`
	Telefone *string `json:"telefone"`
	CPF      *string `json:"cpf"`
}

type UpdateUserRequest struct {
	Email      *string `json:"email"`
	Nome       *string `json:"nome"`
	Telefone   *string `json:"telefone"`
	CPF        *string `json:"cpf"`
	DisabledAt *string `json:"disabled_at"`
}

type CreateInviteRequest struct {
	Email   string `json:"email" binding:"required,email"`
	Subject string `json:"subject" binding:"required,max=200"`
	Body    string `json:"body" binding:"required,max=10000"`
}

type AcceptInviteRequest struct {
	Token    string `json:"token" binding:"required"`
	Password string `json:"password" binding:"required,min=8"`
	Nome     string `json:"nome"`
}

func CreateUser(c *gin.Context) {
	var req CreateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	// binding:"required" only rejects "" — trim first so "   " is rejected too.
	req.Nome = strings.TrimSpace(req.Nome)
	if req.Nome == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": "nome must not be blank"})
		return
	}
	if !validCPF(req.CPF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": "cpf invalid"})
		return
	}

	var existing models.User
	if err := db.DB().Where("email = ?", req.Email).First(&existing).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
		return
	}

	user := models.User{
		Email:    req.Email,
		Nome:     req.Nome,
		Telefone: req.Telefone,
		CPF:      req.CPF,
	}

	if req.Password != nil && *req.Password != "" {
		if len(*req.Password) < 8 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "password must be at least 8 characters"})
			return
		}
		h, ok := HashPasswordOrRespond(c, *req.Password)
		if !ok {
			return
		}
		user.PasswordHash = &h
	}

	if err := db.DB().Create(&user).Error; err != nil {
		logger.Error("Failed to create user: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}

	logger.Info("User created: %s (%s)", user.ID, req.Email)
	c.JSON(http.StatusCreated, gin.H{
		"id":         user.ID,
		"email":      user.Email,
		"nome":       user.Nome,
		"created_at": user.CreatedAt,
	})
}

// UsersPageSize is the fixed page size of GET /v1/users.
const UsersPageSize = 100

func ListUsers(c *gin.Context) {
	page := 1
	if raw := c.Query("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid page"})
			return
		}
		page = n
	}

	var total int64
	if err := db.DB().Model(&models.User{}).Count(&total).Error; err != nil {
		logger.Error("Failed to count users: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}

	// id as tiebreaker keeps page boundaries stable when created_at collides.
	var users []models.User
	if err := db.DB().Order("created_at DESC, id DESC").
		Limit(UsersPageSize).Offset((page - 1) * UsersPageSize).
		Find(&users).Error; err != nil {
		logger.Error("Failed to list users: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}

	result := make([]gin.H, len(users))
	for i, u := range users {
		result[i] = gin.H{
			"id":          u.ID,
			"email":       u.Email,
			"nome":        u.Nome,
			"telefone":    u.Telefone,
			"cpf":         u.CPF,
			"2fa_enabled": u.TwoFAEnabled,
			"created_at":  u.CreatedAt,
			"updated_at":  u.UpdatedAt,
			"disabled_at": u.DisabledAt,
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"users":       result,
		"page":        page,
		"page_size":   UsersPageSize,
		"total":       total,
		"total_pages": (total + UsersPageSize - 1) / UsersPageSize,
	})
}

func GetUser(c *gin.Context) {
	id := c.Param("id")

	user, ok := findUserOr404(c, id)
	if !ok {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"id":          user.ID,
		"email":       user.Email,
		"nome":        user.Nome,
		"telefone":    user.Telefone,
		"cpf":         user.CPF,
		"2fa_enabled": user.TwoFAEnabled,
		"created_at":  user.CreatedAt,
		"updated_at":  user.UpdatedAt,
		"disabled_at": user.DisabledAt,
	})
}

func UpdateUser(c *gin.Context) {
	id := c.Param("id")
	var req UpdateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	user, ok := findUserOr404(c, id)
	if !ok {
		return
	}

	updates := make(map[string]interface{})

	if req.Email != nil && *req.Email != user.Email {
		var existing models.User
		if err := db.DB().Where("email = ?", *req.Email).First(&existing).Error; err == nil {
			c.JSON(http.StatusConflict, gin.H{"error": "email already exists"})
			return
		}
		updates["email"] = *req.Email
	}

	if req.Nome != nil {
		nome := strings.TrimSpace(*req.Nome)
		if nome == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": "nome must not be blank"})
			return
		}
		updates["nome"] = nome
	}
	if req.Telefone != nil {
		updates["telefone"] = *req.Telefone
	}
	if req.CPF != nil {
		if !validCPF(req.CPF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": "cpf invalid"})
			return
		}
		updates["cpf"] = *req.CPF
	}
	disabling := false
	emailChanged := false
	if _, ok := updates["email"]; ok {
		emailChanged = true
	}
	if req.DisabledAt != nil {
		if *req.DisabledAt == "" {
			updates["disabled_at"] = nil
		} else {
			updates["disabled_at"] = time.Now()
			disabling = true
		}
	}

	if len(updates) > 0 {
		if err := db.DB().Model(&user).Updates(updates).Error; err != nil {
			logger.Error("Failed to update user: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
			return
		}
	}

	if disabling || emailChanged {
		db.DB().Model(&models.RefreshToken{}).
			Where("user_id = ? AND revoked_at IS NULL", id).
			Update("revoked_at", time.Now())
		logger.Info("Revoked all refresh tokens for user %s (disabled=%v, email_changed=%v)", id, disabling, emailChanged)
	}

	logger.Info("User updated: %s", id)
	c.JSON(http.StatusOK, gin.H{"message": "user updated"})
}

func CreateInvite(c *gin.Context) {
	var req CreateInviteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	cfg := config.Get()
	opaqueToken := models.GenerateOpaqueToken()
	var invite models.Invite

	err := db.DB().Transaction(func(p_Tx *gorm.DB) error {
		if err := p_Tx.Model(&models.Invite{}).
			Where("email = ? AND used_at IS NULL", req.Email).
			Update("used_at", time.Now()).Error; err != nil {
			return err
		}

		invite = models.Invite{
			Email:     req.Email,
			TokenHash: models.HashToken(opaqueToken),
			ExpiresAt: time.Now().Add(cfg.InviteTTL),
		}
		if err := p_Tx.Create(&invite).Error; err != nil {
			return err
		}
		return mailer.EnqueueInvite(p_Tx, req.Email, req.Subject, req.Body, opaqueToken)
	})
	if errors.Is(err, mailer.ErrMissingLink) || errors.Is(err, mailer.ErrTooLong) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		logger.Error("Failed to create invite: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}

	response := gin.H{
		"message": "invite sent",
		"email":   req.Email,
	}
	if cfg.MailerStub {
		response["token"] = opaqueToken
		response["expires_at"] = invite.ExpiresAt
	}

	logger.Info("Invite created for: %s", req.Email)
	c.JSON(http.StatusCreated, response)
}

func AcceptInvite(c *gin.Context) {
	var req AcceptInviteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request", "details": err.Error()})
		return
	}

	var invite models.Invite
	isSpent := func() bool { return invite.UsedAt != nil || time.Now().After(invite.ExpiresAt) }
	if !FindUsableToken(c, req.Token, &invite, isSpent, "invalid or expired invite") {
		return
	}

	var existingUser models.User
	userExists := db.DB().Where("email = ?", invite.Email).First(&existingUser).Error == nil

	if userExists && existingUser.PasswordHash != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "account already exists"})
		return
	}

	passwordHash, ok := HashPasswordOrRespond(c, req.Password)
	if !ok {
		return
	}

	nome := strings.TrimSpace(req.Nome)
	if nome == "" {
		nome = invite.Email
	}

	var userID string

	if userExists {
		userID = existingUser.ID
		db.DB().Model(&existingUser).Updates(map[string]interface{}{
			"password_hash": passwordHash,
			"nome":          nome,
		})
	} else {
		newUser := models.User{
			Email:        invite.Email,
			PasswordHash: &passwordHash,
			Nome:         nome,
		}
		if err := db.DB().Create(&newUser).Error; err != nil {
			logger.Error("Failed to create user: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
			return
		}
		userID = newUser.ID
	}

	db.DB().Model(&invite).Update("used_at", time.Now())

	logger.Info("Invite accepted: %s (%s)", userID, invite.Email)
	c.JSON(http.StatusOK, gin.H{
		"message": "account activated",
		"user_id": userID,
	})
}
