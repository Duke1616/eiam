package repository

import (
	"context"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/ecodeclub/ekit/slice"
)

// IPersonalTokenRepository 个人 API Token 仓储接口
type IPersonalTokenRepository interface {
	Create(ctx context.Context, pt domain.PersonalToken) (int64, error)
	FindByTokenHash(ctx context.Context, tokenHash string) (domain.PersonalToken, error)
	ListByUser(ctx context.Context, userID int64) ([]domain.PersonalToken, error)
	UpdateStatus(ctx context.Context, id, userID int64, status domain.Status) error
	Delete(ctx context.Context, id, userID int64) error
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
