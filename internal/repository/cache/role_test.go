package cache

import (
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestRoleCache_TenantIsolation(t *testing.T) {
	const tenantID int64 = 42
	testCases := []struct {
		name    string
		ownerID int64
		wantHit bool
	}{
		{name: "本租户角色允许回填", ownerID: tenantID, wantHit: true},
		{name: "共享角色不复制到业务租户", ownerID: 1},
		{name: "其他业务租户的角色不允许回填", ownerID: 43},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cache := NewRoleCache(newTestRedis(t))
			view, err := cache.Snapshot(ctx, tenantID)
			require.NoError(t, err)
			role := domain.Role{TenantID: tc.ownerID, Code: "admin"}

			require.NoError(t, view.SetRoleByCode(ctx, tenantID, role.Code, role))
			got, hit, err := cache.GetRoleByCode(ctx, tenantID, role.Code)

			require.NoError(t, err)
			require.Equal(t, tc.wantHit, hit)
			if hit {
				require.Equal(t, role, got)
			}
		})
	}
}

func TestRoleCache_StaleFill(t *testing.T) {
	const tenantID int64 = 42
	before := domain.Role{TenantID: tenantID, Code: "editor", Name: "旧角色"}
	after := domain.Role{TenantID: tenantID, Code: "editor", Name: "更新后的角色"}
	testCases := []struct {
		name             string
		invalidateTenant int64
		fresh            *domain.Role
		want             *domain.Role
	}{
		{
			name:             "删除后迟到的查询不能恢复旧角色",
			invalidateTenant: tenantID,
		},
		{
			name:             "迟到的查询不能覆盖新版本",
			invalidateTenant: tenantID,
			fresh:            &after,
			want:             &after,
		},
		{
			name:             "其他租户的变更不阻止本租户回填",
			invalidateTenant: 43,
			want:             &before,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cache := NewRoleCache(newTestRedis(t))
			stale, err := cache.Snapshot(ctx, tenantID)
			require.NoError(t, err)

			require.NoError(t, cache.DeleteRoleByCode(ctx, tc.invalidateTenant, before.Code))
			if tc.fresh != nil {
				current, err := cache.Snapshot(ctx, tenantID)
				require.NoError(t, err)
				require.NoError(t, current.SetRoles(ctx, tenantID, []domain.Role{*tc.fresh}))
			}
			require.NoError(t, stale.SetRoles(ctx, tenantID, []domain.Role{before}))

			got, hit, err := cache.GetRoleByCode(ctx, tenantID, before.Code)
			require.NoError(t, err)
			require.Equal(t, tc.want != nil, hit)
			if tc.want != nil {
				require.Equal(t, *tc.want, got)
			}
		})
	}
}
