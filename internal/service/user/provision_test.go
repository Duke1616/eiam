package user

import (
	"cmp"
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	idsourcemocks "github.com/Duke1616/eiam/internal/service/identity_source/mocks"
	tenantmocks "github.com/Duke1616/eiam/internal/service/tenant/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"gorm.io/gorm"
)

func TestProvisionOrLinkIdentity(t *testing.T) {
	ident := domain.UserIdentity{Provider: "staff", IdentityID: "external-1"}
	external := domain.User{Username: "alice"}
	testCases := []struct {
		name      string
		lookupErr error
		jit       bool
		wantErr   error
	}{
		{"已绑定时只读取现有用户", nil, false, nil},
		{"身份查询失败时不创建用户", context.DeadlineExceeded, true, context.DeadlineExceeded},
		{"未开启自动创建时必须手动绑定", gorm.ErrRecordNotFound, false, errs.ErrUserNotLinked},
		{"不能按外部用户名绑定已有账号", gorm.ErrRecordNotFound, true, errs.ErrInvalidParams},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			repo := repomocks.NewMockIUserRepository(ctrl)
			sources := idsourcemocks.NewMockIService(ctrl)
			c := authCoordinator{repo: repo, idsSvc: sources}
			ctx := t.Context()
			repo.EXPECT().FindUserByIdentity(ctx, ident.Provider, ident.IdentityID).Return(domain.User{ID: 9}, tc.lookupErr)
			if tc.lookupErr == gorm.ErrRecordNotFound {
				sources.EXPECT().FindEnabled(ctx, domain.OIDC, ident.Provider).Return(domain.IdentitySource{OIDCConfig: domain.OIDCConfig{JitEnabled: tc.jit}}, nil)
				if tc.jit {
					repo.EXPECT().FindByUsername(ctx, external.Username).Return(domain.User{ID: 10}, nil)
				}
			}
			got, err := c.provisionOrLinkIdentity(ctx, domain.OIDC.String(), external, ident)
			require.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr == nil {
				require.Equal(t, int64(9), got.ID)
			} else {
				require.Zero(t, got.ID)
			}
		})
	}
}

func TestProvisionUserByIdentity(t *testing.T) {
	testCases := []struct {
		name                        string
		bindErr, tenantErr, readErr error
	}{
		{name: "在新租户上下文中读取账号"},
		{name: "绑定失败后不初始化租户", bindErr: context.Canceled},
		{name: "租户初始化失败不继续读取", tenantErr: context.Canceled},
		{name: "新建后回读失败时不能返回登录成功", readErr: context.DeadlineExceeded},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			repo := repomocks.NewMockIUserRepository(ctrl)
			tenants := tenantmocks.NewMockITenantService(ctrl)
			c := authCoordinator{repo: repo, tenantSvc: tenants}
			ctx := t.Context()
			ident := domain.UserIdentity{Provider: "staff", IdentityID: "abc"}
			user := domain.User{Username: "alice", Status: domain.StatusActive, Source: "staff"}
			repo.EXPECT().FindByUsername(ctx, user.Username).Return(domain.User{}, gorm.ErrRecordNotFound)
			repo.EXPECT().Create(ctx, user).Return(int64(9), nil)
			bound := ident
			bound.UserID = 9
			repo.EXPECT().SaveIdentity(ctx, bound).Return(tc.bindErr)
			if tc.bindErr == nil {
				tenants.EXPECT().InitPersonalTenant(ctx, int64(9), "alice").Return(int64(17), tc.tenantErr)
			}
			if tc.bindErr == nil && tc.tenantErr == nil {
				tenantCtx := gomock.Cond(func(ctx context.Context) bool { return ctxutil.GetTenantID(ctx).Int64() == 17 })
				stored := domain.User{ID: 9, Username: "alice"}
				repo.EXPECT().FindById(tenantCtx, int64(9)).Return(stored, tc.readErr)
				if tc.readErr == nil {
					repo.EXPECT().Update(tenantCtx, stored).Return(int64(9), nil)
				}
			}
			wantErr := cmp.Or(tc.bindErr, tc.tenantErr, tc.readErr)
			got, err := c.provisionUserByIdentity(ctx, domain.User{Username: "alice"}, ident)
			require.ErrorIs(t, err, wantErr)
			if wantErr == nil {
				require.Equal(t, int64(9), got.ID)
			} else {
				require.Zero(t, got.ID)
			}
		})
	}
}

func TestLoginTenantSelection(t *testing.T) {
	memberships := []domain.Tenant{{ID: 7}, {ID: 8}}
	testCases := []struct {
		name               string
		memberships        []domain.Tenant
		lookupErr, initErr error
		last, want         int64
	}{
		{name: "保留仍有成员关系的上次租户", memberships: memberships, last: 8, want: 8},
		{name: "退出上次租户后回退并保存", memberships: memberships, last: 9, want: 7},
		{name: "没有成员关系时初始化个人租户", want: 17},
		{name: "查询失败时禁止初始化", lookupErr: context.DeadlineExceeded},
		{name: "初始化失败时中断登录", initErr: context.Canceled},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			ctx := t.Context()
			repo := repomocks.NewMockIUserRepository(ctrl)
			tenants := tenantmocks.NewMockITenantService(ctrl)
			c := authCoordinator{repo: repo, tenantSvc: tenants}
			user := domain.User{ID: 3, Username: "alice", LastActiveTenantID: tc.last}
			tenants.EXPECT().GetTenantsByUserId(ctx, user.ID).Return(tc.memberships, tc.lookupErr)
			if tc.lookupErr == nil && len(tc.memberships) == 0 {
				tenants.EXPECT().InitPersonalTenant(ctx, user.ID, user.Username).Return(int64(17), tc.initErr)
			}
			available, err := c.getOrInitTenants(ctx, user.ID, user.Username)
			if tc.lookupErr != nil || tc.initErr != nil {
				require.Error(t, err)
				require.Empty(t, available)
				return
			}
			require.NoError(t, err)
			if tc.last != tc.want {
				repo.EXPECT().UpdateLastActiveTenantID(ctx, user.ID, tc.want).Return(nil)
			}
			require.Equal(t, tc.want, c.resolveActiveTenant(ctx, user, available))
		})
	}
}
