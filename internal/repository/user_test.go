package repository

import (
	"context"
	"errors"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/cache"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubUserDAO struct {
	dao.IUserDAO
	findStateFn func(ctx context.Context, id int64) (dao.User, error)
	casStatusFn func(ctx context.Context, id, version int64, from, to int) (bool, error)
}

func (s *stubUserDAO) FindCredentialState(ctx context.Context, id int64) (dao.User, error) {
	return s.findStateFn(ctx, id)
}

func (s *stubUserDAO) CompareAndSetStatus(ctx context.Context, id, version int64, from, to int) (bool, error) {
	return s.casStatusFn(ctx, id, version, from, to)
}

type stubUserCache struct {
	cache.IUserCache
	getFn    func(ctx context.Context, uid int64) (domain.CredentialState, error)
	setFn    func(ctx context.Context, uid int64, state domain.CredentialState) error
	deleteFn func(ctx context.Context, uid int64) error
}

func (s *stubUserCache) GetCredentialState(ctx context.Context, uid int64) (domain.CredentialState, error) {
	return s.getFn(ctx, uid)
}

func (s *stubUserCache) SetCredentialState(ctx context.Context, uid int64, state domain.CredentialState) error {
	if s.setFn != nil {
		return s.setFn(ctx, uid, state)
	}
	return nil
}

func (s *stubUserCache) DeleteCredentialState(ctx context.Context, uid int64) error {
	return s.deleteFn(ctx, uid)
}

func TestUserRepository_FindCredentialState(t *testing.T) {
	testCases := []struct {
		name      string
		setup     func() (*stubUserDAO, *stubUserCache)
		want      domain.CredentialState
		wantErr   error
		wantSet   bool
		wantQuery bool
	}{
		{
			name: "命中缓存时直接返回不查库",
			setup: func() (*stubUserDAO, *stubUserCache) {
				d := &stubUserDAO{
					findStateFn: func(context.Context, int64) (dao.User, error) {
						return dao.User{}, errors.New("should not query db")
					},
				}
				c := &stubUserCache{
					getFn: func(context.Context, int64) (domain.CredentialState, error) {
						return domain.CredentialState{Username: "alice", Status: domain.StatusActive, Version: 3}, nil
					},
				}
				return d, c
			},
			want: domain.CredentialState{Username: "alice", Status: domain.StatusActive, Version: 3},
		},
		{
			name: "缓存未命中时回源DB并回填缓存",
			setup: func() (*stubUserDAO, *stubUserCache) {
				d := &stubUserDAO{
					findStateFn: func(context.Context, int64) (dao.User, error) {
						return dao.User{Username: "alice", Status: int(domain.StatusActive), Version: 2}, nil
					},
				}
				c := &stubUserCache{
					getFn: func(context.Context, int64) (domain.CredentialState, error) {
						return domain.CredentialState{}, cache.ErrCacheNotFound
					},
				}
				return d, c
			},
			want: domain.CredentialState{Username: "alice", Status: domain.StatusActive, Version: 2},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d, c := tc.setup()
			repo := NewUserRepository(d, nil, c)
			got, err := repo.FindCredentialState(context.Background(), 7)
			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestUserRepository_CompareAndSetStatusEvictsCache(t *testing.T) {
	redisErr := errors.New("redis connection reset")

	testCases := []struct {
		name        string
		failTimes   int
		wantChanged bool
		wantErr     error
		wantCalls   int
	}{
		{
			name:        "首次驱逐失败后重试成功",
			failTimes:   1,
			wantChanged: true,
			wantCalls:   2,
		},
		{
			name:        "两次驱逐均失败时显式返回错误避免静默FailOpen",
			failTimes:   2,
			wantChanged: true,
			wantErr:     redisErr,
			wantCalls:   2,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			d := &stubUserDAO{
				casStatusFn: func(context.Context, int64, int64, int, int) (bool, error) {
					return true, nil
				},
			}
			c := &stubUserCache{
				deleteFn: func(context.Context, int64) error {
					calls++
					if calls <= tc.failTimes {
						return redisErr
					}
					return nil
				},
			}

			repo := NewUserRepository(d, nil, c)
			changed, err := repo.CompareAndSetStatus(context.Background(), 7, 1, domain.StatusActive, domain.StatusDisable)
			assert.Equal(t, tc.wantChanged, changed)
			assert.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantCalls, calls)
		})
	}
}
