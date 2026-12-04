package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/pkg/ctxutil"
)

// CreatePersonalTokenReq 创建个人 API Token 请求
type CreatePersonalTokenReq struct {
	TenantID  int64
	UserID    int64
	Name      string
	ExpiresAt int64
}

// IPersonalTokenService 租户内个人 API Token 服务接口
type IPersonalTokenService interface {
	Create(ctx context.Context, req CreatePersonalTokenReq) (domain.PersonalToken, error)
	ListMine(ctx context.Context, userID int64) ([]domain.PersonalToken, error)
	UpdateStatus(ctx context.Context, id, userID int64, status domain.Status) error
	Delete(ctx context.Context, id, userID int64) error
	Verify(ctx context.Context, rawToken string) (domain.PersonalToken, error)
}

type personalTokenService struct {
	repo     repository.IPersonalTokenRepository
	userRepo repository.IUserRepository
}

// NewPersonalTokenService 构造个人 API Token 服务
func NewPersonalTokenService(repo repository.IPersonalTokenRepository, userRepo repository.IUserRepository) IPersonalTokenService {
	return &personalTokenService{
		repo:     repo,
		userRepo: userRepo,
	}
}

func (s *personalTokenService) Create(ctx context.Context, req CreatePersonalTokenReq) (domain.PersonalToken, error) {
	if req.TenantID <= 0 || req.UserID <= 0 {
		return domain.PersonalToken{}, fmt.Errorf("%w: 缺少有效的用户或租户上下文", errs.ErrInvalidParams)
	}

	prefixHex, err := randomHex(8)
	if err != nil {
		return domain.PersonalToken{}, err
	}
	secretHex, err := randomHex(48)
	if err != nil {
		return domain.PersonalToken{}, err
	}

	tokenPrefix := domain.PersonalTokenPrefix + prefixHex
	rawToken := tokenPrefix + "_" + secretHex

	pt := domain.PersonalToken{
		TenantID:    req.TenantID,
		UserID:      req.UserID,
		Name:        strings.TrimSpace(req.Name),
		TokenPrefix: tokenPrefix,
		TokenHash:   hashToken(rawToken),
		RawToken:    rawToken,
		ExpiresAt:   req.ExpiresAt,
		Status:      domain.StatusActive,
	}

	id, err := s.repo.Create(ctx, pt)
	if err != nil {
		return domain.PersonalToken{}, fmt.Errorf("创建个人 API Token 失败: %w", err)
	}
	pt.ID = id
	return pt, nil
}

func (s *personalTokenService) ListMine(ctx context.Context, userID int64) ([]domain.PersonalToken, error) {
	return s.repo.ListByUser(ctx, userID)
}

func (s *personalTokenService) UpdateStatus(ctx context.Context, id, userID int64, status domain.Status) error {
	if status != domain.StatusActive && status != domain.StatusDisable {
		return errs.ErrInvalidParams
	}
	return s.repo.UpdateStatus(ctx, id, userID, status)
}

func (s *personalTokenService) Delete(ctx context.Context, id, userID int64) error {
	return s.repo.Delete(ctx, id, userID)
}

func (s *personalTokenService) Verify(ctx context.Context, rawToken string) (domain.PersonalToken, error) {
	trimmed := strings.TrimSpace(rawToken)
	if !domain.IsPersonalToken(trimmed) {
		return domain.PersonalToken{}, errs.ErrInvalidToken
	}

	pt, err := s.repo.FindByTokenHash(ctx, hashToken(trimmed))
	if err != nil {
		return domain.PersonalToken{}, errs.ErrPersonalTokenNotFound
	}
	if pt.Status != domain.StatusActive {
		return domain.PersonalToken{}, errs.ErrPersonalTokenDisabled
	}
	if pt.ExpiresAt > 0 && time.Now().UnixMilli() > pt.ExpiresAt {
		return domain.PersonalToken{}, errs.ErrPersonalTokenExpired
	}

	// 实时查询用户以获取最新 Username 并确保账号未遭禁用
	userCtx := ctxutil.WithUserAndTenant(ctx, pt.UserID, pt.TenantID)
	u, err := s.userRepo.FindById(userCtx, pt.UserID)
	if err != nil {
		return domain.PersonalToken{}, errs.ErrInvalidUser
	}
	if u.IsDisabled() {
		return domain.PersonalToken{}, errs.ErrUserLocked
	}
	pt.Username = u.Username
	return pt, nil
}

func hashToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func randomHex(length int) (string, error) {
	buf := make([]byte, length/2)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
