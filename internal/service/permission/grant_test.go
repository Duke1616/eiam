package permission

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	policymocks "github.com/Duke1616/eiam/internal/service/policy/mocks"
	rolemocks "github.com/Duke1616/eiam/internal/service/role/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRevokeUserAuthorizations(t *testing.T) {
	testCases := []struct {
		name                string
		detachErr, purgeErr error
	}{
		{name: "先解除策略再清理角色"},
		{name: "策略清理失败时不继续", detachErr: context.Canceled},
		{name: "角色清理失败上报调用方", purgeErr: context.DeadlineExceeded},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			policies := policymocks.NewMockIPolicyService(ctrl)
			bindings := repomocks.NewMockIRoleBindingRepository(ctrl)
			svc := permissionService{policySvc: policies, bindings: bindings}
			detached := policies.EXPECT().DetachAllFromUser(t.Context(), "alice").Return(tc.detachErr)
			wantErr := tc.detachErr
			if tc.detachErr == nil {
				bindings.EXPECT().PurgeUser(t.Context(), "alice").After(detached).Return(tc.purgeErr)
				wantErr = tc.purgeErr
			}
			require.ErrorIs(t, svc.RevokeUserAuthorizations(t.Context(), "alice"), wantErr)
		})
	}
}

func TestRemoveRolesFromUser(t *testing.T) {
	testCases := []struct {
		name, tenant, username, role string
		wantErr                      error
	}{
		{"个人空间保护所有者", domain.PersonalTenantCode(9), "alice", "admin", errs.ErrPersonalTenantAdminUnassignForbidden},
		{"旧个人空间保护所有者", "alice-personal", "alice", "admin", errs.ErrPersonalTenantAdminUnassignForbidden},
		{"可撤销其他管理员", domain.PersonalTenantCode(9), "bob", "admin", nil},
		{"可撤销普通角色", "team", "alice", "reader", nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			users := repomocks.NewMockIUserRepository(ctrl)
			tenants := repomocks.NewMockITenantRepository(ctrl)
			bindings := repomocks.NewMockIRoleBindingRepository(ctrl)
			svc := permissionService{userRepo: users, tenantRepo: tenants, bindings: bindings}
			ctx := ctxutil.WithTenantID(t.Context(), 7)
			tenants.EXPECT().FindById(ctx, int64(7)).Return(domain.Tenant{Code: tc.tenant}, nil)
			if tc.tenant == domain.PersonalTenantCode(9) {
				users.EXPECT().FindById(ctx, int64(9)).Return(domain.User{Username: "alice"}, nil)
			}
			if tc.wantErr == nil {
				bindings.EXPECT().Remove(ctx, []string{domain.UserSubject(tc.username)}, []string{domain.RoleSubject(tc.role)}).Return(nil)
			}
			ok, err := svc.RemoveRolesFromUser(ctx, []string{tc.username, tc.username}, []string{tc.role, tc.role})
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantErr == nil, ok)
		})
	}
}

func TestAddRoleInheritance(t *testing.T) {
	child, parent, mid := domain.RoleSubject("child"), domain.RoleSubject("parent"), domain.RoleSubject("mid")
	testCases := []struct {
		name    string
		graph   map[string][]string
		wantErr error
	}{
		{"允许合法继承", map[string][]string{child: nil, parent: nil}, nil},
		{"父角色不存在", map[string][]string{child: nil}, errs.ErrRoleNotFound},
		{"子角色不存在", map[string][]string{parent: nil}, errs.ErrRoleNotFound},
		{"拒绝间接成环", map[string][]string{child: nil, parent: {mid}, mid: {child}}, errs.ErrRoleCycleInheritance},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			bindings := repomocks.NewMockIRoleBindingRepository(ctrl)
			svc := permissionService{bindings: bindings}
			ctx := ctxutil.WithTenantID(t.Context(), 7)
			tx, cancel := context.WithCancel(ctx)
			defer cancel()
			bindings.EXPECT().WithRoleGraph(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, fn func(context.Context, map[string][]string) error) error {
				return fn(tx, tc.graph)
			})
			if tc.wantErr == nil {
				bindings.EXPECT().Insert(tx, []domain.RoleBinding{{TenantID: 7, SubjectURN: child, TargetURN: parent}}).Return(nil)
			}
			ok, err := svc.AddRoleInheritance(ctx, "child", "parent")
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantErr == nil, ok)
		})
	}
}

func TestRemoveRoleInheritance(t *testing.T) {
	testCases := []struct {
		name    string
		child   domain.Role
		wantErr error
	}{
		{"两个系统角色的继承关系不可变", domain.Role{Type: domain.RoleTypeSystem}, errs.ErrImmutableInheritance},
		{"自定义角色可解除继承", domain.Role{Type: domain.RoleTypeCustom}, nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			bindings := repomocks.NewMockIRoleBindingRepository(ctrl)
			roles := rolemocks.NewMockIRoleService(ctrl)
			svc := permissionService{bindings: bindings, roleSvc: roles}
			ctx := ctxutil.WithTenantID(t.Context(), 7)
			roles.EXPECT().GetByCode(ctx, "child").Return(tc.child, nil)
			roles.EXPECT().GetByCode(ctx, "parent").Return(domain.Role{Type: domain.RoleTypeSystem}, nil)
			if tc.wantErr == nil {
				bindings.EXPECT().Remove(ctx, []string{domain.RoleSubject("child")}, []string{domain.RoleSubject("parent")}).Return(nil)
			}
			ok, err := svc.RemoveRoleInheritance(ctx, "child", "parent")
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantErr == nil, ok)
		})
	}
}

func TestParentRoles(t *testing.T) {
	testCases := []struct {
		name      string
		roleType  uint8
		immutable bool
	}{
		{"系统角色间的直接继承不可修改", domain.RoleTypeSystem, true},
		{"自定义角色可解除系统父角色", domain.RoleTypeCustom, false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := ctxutil.WithTenantID(t.Context(), 7)
			graph := permissionGraph(t)
			_, err := graph.AddGroupingPolicies([][]string{
				{domain.RoleSubject("reader"), domain.RoleSubject("staff"), "7"},
				{domain.RoleSubject("staff"), domain.RoleSubject("member"), "7"},
				{domain.RoleSubject("reader"), domain.RoleSubject("admin"), "8"},
			})
			require.NoError(t, err)
			roles := rolemocks.NewMockIRoleService(gomock.NewController(t))
			roles.EXPECT().GetByCode(ctx, "reader").Return(domain.Role{Code: "reader", Type: tc.roleType}, nil)
			roles.EXPECT().ListByIncludeCodes(ctx, gomock.InAnyOrder([]string{"staff", "member"})).Return([]domain.Role{
				{Code: "staff", Type: domain.RoleTypeSystem}, {Code: "member", Type: domain.RoleTypeCustom},
			}, nil)
			svc := permissionService{enforcer: graph, roleSvc: roles}
			got, err := svc.GetParentRoles(ctx, "reader")
			require.NoError(t, err)
			require.ElementsMatch(t, []domain.InheritanceInfo{{Code: "staff", IsDirect: true, IsImmutable: tc.immutable}, {Code: "member"}}, got)
		})
	}
}
