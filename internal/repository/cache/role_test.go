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
			c := NewRoleCache(newTestRedis(t))
			role := domain.Role{TenantID: tc.ownerID, Code: "admin"}

			require.NoError(t, c.SetRoleByCode(ctx, tenantID, role.Code, role))
			got, hit, err := c.GetRoleByCode(ctx, tenantID, role.Code)

			require.NoError(t, err)
			require.Equal(t, tc.wantHit, hit)
			if hit {
				require.Equal(t, role, got)
			}
		})
	}
}
