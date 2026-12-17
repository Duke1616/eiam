package token

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type memoryPersonalTokenRepo struct {
	byHash map[string]domain.PersonalToken
	nextID int64
}

func newMemoryPersonalTokenRepo() *memoryPersonalTokenRepo {
	return &memoryPersonalTokenRepo{
		byHash: make(map[string]domain.PersonalToken),
	}
}

func (m *memoryPersonalTokenRepo) Create(_ context.Context, pt domain.PersonalToken) (int64, error) {
	m.nextID++
	pt.ID = m.nextID
	m.byHash[pt.TokenHash] = pt
	return pt.ID, nil
}

func (m *memoryPersonalTokenRepo) FindByTokenHash(_ context.Context, tokenHash string) (domain.PersonalToken, error) {
	pt, ok := m.byHash[tokenHash]
	if !ok {
		return domain.PersonalToken{}, errors.New("not found")
	}
	return pt, nil
}

func (m *memoryPersonalTokenRepo) ListByUser(_ context.Context, userID int64) ([]domain.PersonalToken, error) {
	var res []domain.PersonalToken
	for _, pt := range m.byHash {
		if pt.UserID == userID {
			res = append(res, pt)
		}
	}
	return res, nil
}

func (m *memoryPersonalTokenRepo) UpdateStatus(_ context.Context, id, userID int64, status domain.Status) error {
	for k, pt := range m.byHash {
		if pt.ID == id && pt.UserID == userID {
			pt.Status = status
			m.byHash[k] = pt
			return nil
		}
	}
	return errors.New("not found")
}

func (m *memoryPersonalTokenRepo) Delete(_ context.Context, id, userID int64) error {
	for k, pt := range m.byHash {
		if pt.ID == id && pt.UserID == userID {
			delete(m.byHash, k)
			return nil
		}
	}
	return errors.New("not found")
}

func (m *memoryPersonalTokenRepo) DeleteByUser(_ context.Context, userID int64) error {
	for k, pt := range m.byHash {
		if pt.UserID == userID {
			delete(m.byHash, k)
		}
	}
	return nil
}

func TestPersonalTokenService_Lifecycle(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := newMemoryPersonalTokenRepo()
	userRepo := repomocks.NewMockIUserRepository(ctrl)
	svc := NewPersonalTokenService(repo, userRepo)
	ctx := context.Background()

	validPt, err := svc.Create(ctx, CreatePersonalTokenReq{
		TenantID: 1001,
		UserID:   42,
		Name:     "cli-token",
	})
	require.NoError(t, err)
	assert.True(t, domain.IsPersonalToken(validPt.RawToken))

	userDisabledPt, err := svc.Create(ctx, CreatePersonalTokenReq{
		TenantID: 1001,
		UserID:   99,
		Name:     "banned-user-token",
	})
	require.NoError(t, err)

	expiredPt, err := svc.Create(ctx, CreatePersonalTokenReq{
		TenantID:  1001,
		UserID:    42,
		Name:      "expired-token",
		ExpiresAt: time.Now().Add(-time.Minute).UnixMilli(),
	})
	require.NoError(t, err)

	disabledPt, err := svc.Create(ctx, CreatePersonalTokenReq{
		TenantID: 1001,
		UserID:   42,
		Name:     "disabled-token",
	})
	require.NoError(t, err)
	require.NoError(t, svc.UpdateStatus(ctx, disabledPt.ID, 42, domain.StatusDisable))

	testCases := []struct {
		name     string
		before   func()
		rawToken string
		wantErr  error
		wantTID  int64
		wantUID  int64
	}{
		{
			name: "合法个人 Token 校验通过并实时填充最新 Username",
			before: func() {
				userRepo.EXPECT().FindCredentialState(gomock.Any(), int64(42)).Return(domain.CredentialState{
					Username: "zhangsan",
					Status:   domain.StatusActive,
				}, nil)
			},
			rawToken: validPt.RawToken,
			wantTID:  1001,
			wantUID:  42,
		},
		{
			name: "所属用户已被禁用时 Token 拒绝",
			before: func() {
				userRepo.EXPECT().FindCredentialState(gomock.Any(), int64(99)).Return(domain.CredentialState{
					Username: "banned",
					Status:   domain.StatusDisable,
				}, nil)
			},
			rawToken: userDisabledPt.RawToken,
			wantErr:  errs.ErrUserDisabled,
		},
		{
			name:     "非 eiam_pat 前缀拒绝",
			before:   func() {},
			rawToken: "Bearer jwt_xxx",
			wantErr:  errs.ErrInvalidToken,
		},
		{
			name:     "不存在的 Token 拒绝",
			before:   func() {},
			rawToken: "eiam_pat_unknown_secret",
			wantErr:  errs.ErrPersonalTokenNotFound,
		},
		{
			name:     "已过期 Token 拒绝",
			before:   func() {},
			rawToken: expiredPt.RawToken,
			wantErr:  errs.ErrPersonalTokenExpired,
		},
		{
			name:     "已禁用 Token 拒绝",
			before:   func() {},
			rawToken: disabledPt.RawToken,
			wantErr:  errs.ErrPersonalTokenDisabled,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tc.before()
			got, err := svc.Verify(ctx, tc.rawToken)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantTID, got.TenantID)
			assert.Equal(t, tc.wantUID, got.UserID)
			assert.Equal(t, "zhangsan", got.Username)
		})
	}
}
