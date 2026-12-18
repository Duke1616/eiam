package cache

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestDeleteAttachedForAllTenants(t *testing.T) {
	c := NewPolicyCache(newTestRedis(t))
	ctx := t.Context()
	view, err := c.Snapshot(ctx)
	require.NoError(t, err)

	require.NoError(t, view.SetAttachedCodes(ctx, 1, "user", "alice", []string{"p1"}))
	require.NoError(t, view.SetAttachedCodes(ctx, 2, "user", "alice", []string{"p2"}))
	require.NoError(t, view.SetAttachedCodes(ctx, 1, "user", "alice2", []string{"p3"}))
	require.NoError(t, view.SetAttachedCodes(ctx, 1, "role", "alice", []string{"p4"}))
	require.NoError(t, view.SetAttachedCodes(ctx, 1, "user", "a*e", []string{"p5"}))
	require.NoError(t, view.SetAttachedCodes(ctx, 1, "user", "abc", []string{"p6"}))

	require.NoError(t, c.DeleteAttachedForAllTenants(ctx, "user", "alice"))
	require.NoError(t, c.DeleteAttachedForAllTenants(ctx, "user", "a*e"))

	testCases := []struct {
		name     string
		tid      int64
		subType  string
		subCode  string
		wantHit  bool
		wantCode []string
	}{
		{name: "租户1的用户主体被驱逐", tid: 1, subType: "user", subCode: "alice", wantHit: false},
		{name: "租户2的用户主体被驱逐", tid: 2, subType: "user", subCode: "alice", wantHit: false},
		{name: "含通配符的主体被驱逐", tid: 1, subType: "user", subCode: "a*e", wantHit: false},
		{name: "后缀相近的主体保留", tid: 1, subType: "user", subCode: "alice2", wantHit: true, wantCode: []string{"p3"}},
		{name: "同名的角色主体保留", tid: 1, subType: "role", subCode: "alice", wantHit: true, wantCode: []string{"p4"}},
		{name: "通配符不会误伤其它主体", tid: 1, subType: "user", subCode: "abc", wantHit: true, wantCode: []string{"p6"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			codes, hit, err := c.GetAttachedCodes(ctx, tc.tid, tc.subType, tc.subCode)
			require.NoError(t, err)
			require.Equal(t, tc.wantHit, hit)
			require.Equal(t, tc.wantCode, codes)
		})
	}
}

func TestPolicyCache_Fill(t *testing.T) {
	const tenantID int64 = 42
	testCases := []struct {
		name       string
		ownerID    int64
		invalidate bool
		wantHit    bool
	}{
		{name: "本租户策略正常回填", ownerID: tenantID, wantHit: true},
		{name: "共享策略不写入业务租户缓存", ownerID: 1},
		{name: "失效前的查询不能恢复已删除策略", ownerID: tenantID, invalidate: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cache := NewPolicyCache(newTestRedis(t))
			view, err := cache.Snapshot(ctx)
			require.NoError(t, err)
			policy := domain.Policy{TenantID: tc.ownerID, Code: "ticket:view"}
			if tc.invalidate {
				require.NoError(t, cache.DeletePolicyByCode(ctx, tenantID, policy.Code))
			}

			require.NoError(t, view.SetPolicies(ctx, tenantID, []domain.Policy{policy}))
			got, hit, err := cache.GetPolicyByCode(ctx, tenantID, policy.Code)

			require.NoError(t, err)
			require.Equal(t, tc.wantHit, hit)
			if hit {
				require.Equal(t, policy, got)
			}
		})
	}
}

func TestPolicyCache_StaleAssignments(t *testing.T) {
	testCases := []struct {
		name       string
		invalidate func(context.Context, IPolicyCache) error
	}{
		{
			name: "本租户解绑后旧查询不能恢复挂载",
			invalidate: func(ctx context.Context, c IPolicyCache) error {
				return c.DeleteAttached(ctx, 42, "user", "alice")
			},
		},
		{
			name: "跨租户注销时即使缓存为空也要阻止旧查询回填",
			invalidate: func(ctx context.Context, c IPolicyCache) error {
				return c.DeleteAttachedForAllTenants(ctx, "user", "alice")
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cache := NewPolicyCache(newTestRedis(t))
			stale, err := cache.Snapshot(ctx)
			require.NoError(t, err)

			require.NoError(t, tc.invalidate(ctx, cache))
			require.NoError(t, stale.SetAttachedCodes(ctx, 42, "user", "alice", []string{"old"}))

			_, hit, err := cache.GetAttachedCodes(ctx, 42, "user", "alice")
			require.NoError(t, err)
			require.False(t, hit)

			current, err := cache.Snapshot(ctx)
			require.NoError(t, err)
			require.NoError(t, current.SetAttachedCodes(ctx, 42, "user", "alice", []string{"new"}))
			codes, hit, err := cache.GetAttachedCodes(ctx, 42, "user", "alice")
			require.NoError(t, err)
			require.True(t, hit)
			require.Equal(t, []string{"new"}, codes)
		})
	}
}
