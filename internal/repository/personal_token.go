package repository

import (
	"context"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/ecodeclub/ekit/slice"
)

// IPersonalTokenRepository 个人 API Token 仓储接口
//
//go:generate mockgen -package=repomocks -destination=./mocks/personal_token.mock.go github.com/Duke1616/eiam/internal/repository IPersonalTokenRepository
type IPersonalTokenRepository interface {
	// Create 在当前租户为指定用户创建令牌，只持久化校验用的摘要。
	Create(ctx context.Context, pt domain.PersonalToken) (int64, error)
	// FindByTokenHash 按摘要定位令牌，供尚未建立租户上下文的鉴权入口使用。
	FindByTokenHash(ctx context.Context, tokenHash string) (domain.PersonalToken, error)
	// ListByUser 列出用户在当前租户拥有的令牌。
	ListByUser(ctx context.Context, userID int64) ([]domain.PersonalToken, error)
	// UpdateStatus 按当前租户和令牌所有者限定状态更新范围。
	UpdateStatus(ctx context.Context, id, userID int64, status domain.Status) error
	// Delete 按当前租户和令牌所有者删除单个令牌。
	Delete(ctx context.Context, id, userID int64) error
	// DeleteByUser 跨租户清除该用户的全部个人令牌
	DeleteByUser(ctx context.Context, userID int64) error
}

type personalTokenRepository struct {
	dao dao.IPersonalTokenDAO
}

// NewPersonalTokenRepository 构造个人 API Token 仓储
func NewPersonalTokenRepository(d dao.IPersonalTokenDAO) IPersonalTokenRepository {
	return &personalTokenRepository{dao: d}
}

func (r *personalTokenRepository) Create(ctx context.Context, pt domain.PersonalToken) (int64, error) {
	return r.dao.Create(ctx, dao.PersonalToken{
		TenantID:    pt.TenantID,
		UserID:      pt.UserID,
		Name:        pt.Name,
		TokenPrefix: pt.TokenPrefix,
		TokenHash:   pt.TokenHash,
		ExpiresAt:   pt.ExpiresAt,
		Status:      uint8(pt.Status),
	})
}

func (r *personalTokenRepository) FindByTokenHash(ctx context.Context, tokenHash string) (domain.PersonalToken, error) {
	pt, err := r.dao.FindByTokenHash(ctx, tokenHash)
	if err != nil {
		return domain.PersonalToken{}, err
	}
	return r.toDomain(pt), nil
}

func (r *personalTokenRepository) ListByUser(ctx context.Context, userID int64) ([]domain.PersonalToken, error) {
	pts, err := r.dao.ListByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	return slice.Map(pts, func(_ int, src dao.PersonalToken) domain.PersonalToken {
		return r.toDomain(src)
	}), nil
}

func (r *personalTokenRepository) UpdateStatus(ctx context.Context, id, userID int64, status domain.Status) error {
	return r.dao.UpdateStatus(ctx, id, userID, uint8(status))
}

func (r *personalTokenRepository) Delete(ctx context.Context, id, userID int64) error {
	return r.dao.Delete(ctx, id, userID)
}

func (r *personalTokenRepository) DeleteByUser(ctx context.Context, userID int64) error {
	return r.dao.DeleteByUser(ctx, userID)
}

func (r *personalTokenRepository) toDomain(pt dao.PersonalToken) domain.PersonalToken {
	return domain.PersonalToken{
		ID:          pt.ID,
		TenantID:    pt.TenantID,
		UserID:      pt.UserID,
		Name:        pt.Name,
		TokenPrefix: pt.TokenPrefix,
		TokenHash:   pt.TokenHash,
		ExpiresAt:   pt.ExpiresAt,
		Status:      domain.Status(pt.Status),
		Ctime:       pt.Ctime,
		Utime:       pt.Utime,
	}
}
