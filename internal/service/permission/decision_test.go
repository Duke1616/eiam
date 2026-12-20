package permission

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/authz"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	policymocks "github.com/Duke1616/eiam/internal/service/policy/mocks"
	resourcemocks "github.com/Duke1616/eiam/internal/service/resource/mocks"
	rolemocks "github.com/Duke1616/eiam/internal/service/role/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func permissionGraph(t *testing.T) *casbin.SyncedEnforcer {
	t.Helper()
	m, err := model.NewModelFromString(`[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub, "ANY") && r.obj == p.obj`)
	require.NoError(t, err)
	en, err := casbin.NewSyncedEnforcer(m)
	require.NoError(t, err)
	_, err = en.AddGroupingPolicies([][]string{
		{domain.UserSubject("alice"), domain.GroupSubject("ops"), "7"},
		{domain.GroupSubject("ops"), domain.RoleSubject("reader"), "7"},
		{domain.UserSubject("alice"), domain.RoleSubject("admin"), "8"},
	})
	require.NoError(t, err)
	return en
}

func actionPolicy(effect domain.Effect, action string) domain.Policy {
	return domain.Policy{Statement: []domain.Statement{{Effect: effect, Action: []string{action}, Resource: []string{"*"}}}}
}

// 操作租户 8 的同名账号拥有 admin，判定只能读取原始租户 7 的角色和策略。
func TestAPIDecisionAcrossTenants(t *testing.T) {
	engine, err := authz.NewOPAAuthorizer(t.Context())
	require.NoError(t, err)
	graph := permissionGraph(t)
	ctx := ctxutil.WithOriginTenantID(ctxutil.WithTenantID(t.Context(), 8), 7)
	api := domain.API{ID: 1, Service: "ticket", Method: "POST", Path: "/list", FilterProfile: "rows"}
	codes := []string{"ticket:view"}
	parent := actionPolicy(domain.Allow, "ticket:edit")
	deny := actionPolicy(domain.Deny, "ticket:view")
	scoped := actionPolicy(domain.Allow, "ticket:view")
	scoped.Statement[0].AccessScope = &pbac.AccessScope{Predicate: &pbac.Predicate{Key: "ticket:owner", Operator: pbac.StringEquals, Values: []pbac.Operand{pbac.Ref(pbac.PrincipalUsername)}}}
	testCases := []struct {
		name                    string
		attached, inline        []domain.Policy
		system, allowed, scoped bool
		wantErr                 error
	}{
		{name: "无匹配策略默认拒绝"},
		{name: "依赖权限允许访问", attached: []domain.Policy{parent}, allowed: true},
		{name: "角色内联拒绝优先于依赖权限", attached: []domain.Policy{parent}, inline: []domain.Policy{deny}},
		{name: "数据范围解析为当前用户名", inline: []domain.Policy{scoped}, allowed: true, scoped: true},
		{name: "系统级权限在展开依赖前拒绝", system: true, wantErr: errs.ErrForbidden},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			resources := resourcemocks.NewMockIResourceService(ctrl)
			perms := repomocks.NewMockIPermissionRepository(ctrl)
			policies := policymocks.NewMockIPolicyService(ctrl)
			roles := rolemocks.NewMockIRoleService(ctrl)
			svc := permissionService{permRepo: perms, resourceSvc: resources, policySvc: policies, roleSvc: roles, enforcer: graph, authorizer: engine, boundary: authz.NewBoundaryChecker(perms, nil)}
			resources.EXPECT().FindAPIByPath(ctx, api.Service, api.Method, api.Path).Return(api, nil)
			perms.EXPECT().FindCodesByResource(ctx, api.URN()).Return(codes, nil)
			if tc.system {
				perms.EXPECT().FindByActions(ctx, codes).Return([]domain.Permission{{Code: codes[0], Scope: domain.ScopeSystem}}, nil)
			} else {
				perms.EXPECT().FindByActions(ctx, codes).Return(nil, nil)
				perms.EXPECT().FindParentsByNeeds(ctx, codes).Return([]string{"ticket:edit", "ticket:view"}, nil)
				origin := gomock.Cond(func(c context.Context) bool { return ctxutil.GetTenantID(c).Int64() == 7 })
				subjects := []domain.Subject{{Type: domain.SubjectTypeUser, ID: "alice"}, {Type: domain.SubjectTypeGroup, ID: "ops"}, {Type: domain.SubjectTypeRole, ID: "reader"}}
				policies.EXPECT().GetAttachedBySubjects(origin, gomock.InAnyOrder(subjects)).Return(map[string][]domain.Policy{"group:ops": tc.attached}, nil)
				roles.EXPECT().ListByIncludeCodes(origin, []string{"reader"}).Return([]domain.Role{{InlinePolicies: tc.inline}}, nil)
			}
			got, err := svc.CheckAPIDecision(ctx, "alice", api.Service, api.Method, api.Path)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.allowed, got.Allowed)
			if tc.wantErr == nil {
				require.Equal(t, api.FilterProfile, got.FilterProfile)
			}
			if tc.scoped {
				require.NotNil(t, got.AllowAccessScope)
				require.NotNil(t, got.AllowAccessScope.Predicate)
				require.Equal(t, []pbac.Operand{pbac.Literal("alice")}, got.AllowAccessScope.Predicate.Values)
			}
		})
	}
}

func TestAuthorizedMenuTree(t *testing.T) {
	engine, err := authz.NewOPAAuthorizer(t.Context())
	require.NoError(t, err)
	graph := permissionGraph(t)
	ctx := ctxutil.WithTenantID(t.Context(), 7)
	root := domain.Menu{ID: 1, Name: "root"}
	web := domain.MenuMeta{Platforms: []string{"web"}}
	tickets := domain.Menu{ID: 2, ParentID: 1, Name: "tickets", Meta: web}
	admin := domain.Menu{ID: 3, ParentID: 1, Name: "admin", Meta: web}
	public := domain.Menu{ID: 4, Name: "help", Meta: domain.MenuMeta{Platforms: []string{"mobile"}}}
	menus := []domain.Menu{root, tickets, admin, public}
	testCases := []struct {
		name, platform string
		want           []string
	}{
		{"按平台保留父级且排除系统菜单", "web", []string{"root", "tickets"}},
		{"未绑定的公共叶子仍然可见", "", []string{"root", "tickets", "help"}},
		{"平台不匹配时提前返回", "desktop", nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			resources := resourcemocks.NewMockIResourceService(ctrl)
			perms := repomocks.NewMockIPermissionRepository(ctrl)
			policies := policymocks.NewMockIPolicyService(ctrl)
			roles := rolemocks.NewMockIRoleService(ctrl)
			svc := permissionService{permRepo: perms, resourceSvc: resources, policySvc: policies, roleSvc: roles, enforcer: graph, authorizer: engine, boundary: authz.NewBoundaryChecker(perms, nil)}
			resources.EXPECT().ListAllMenus(ctx).Return(menus, nil)
			if len(tc.want) > 0 {
				perms.EXPECT().FindCodesByResourceURNs(ctx, gomock.Any()).Return(map[string][]string{tickets.URN(): {"ticket:view"}, admin.URN(): {"iam:admin"}}, nil)
				perms.EXPECT().FindByActions(ctx, gomock.InAnyOrder([]string{"ticket:view", "iam:admin"})).Return([]domain.Permission{{Code: "iam:admin", Scope: domain.ScopeSystem}}, nil)
				policies.EXPECT().GetAttachedBySubjects(gomock.Any(), gomock.Any()).Return(map[string][]domain.Policy{"user:alice": {actionPolicy(domain.Allow, "*")}}, nil)
				roles.EXPECT().ListByIncludeCodes(gomock.Any(), []string{"reader"}).Return(nil, nil)
			}
			var tree domain.MenuTree
			var err error
			if tc.platform == "" {
				tree, err = svc.GetAuthorizedMenus(ctx, "alice")
			} else {
				tree, err = svc.GetAuthorizedMenusByPlatform(ctx, "alice", tc.platform)
			}
			require.NoError(t, err)
			var names []string
			for _, menu := range tree.Flatten() {
				names = append(names, menu.Name)
			}
			require.ElementsMatch(t, tc.want, names)
		})
	}
}

func TestPolicySummary(t *testing.T) {
	permissions := []domain.Permission{{Service: "ticket", Code: "ticket:view"}, {Service: "ticket", Code: "ticket:delete"}}
	testCases := []struct {
		name, action string
		denyDelete   bool
		fetchErr     error
	}{
		{"全局通配符覆盖所有服务", "*", false, nil},
		{"服务通配符覆盖全部操作", "ticket:*", false, nil},
		{"显式拒绝单独分组", "*", true, nil},
		{"权限点加载失败不返回摘要", "ticket:*", false, context.Canceled},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			ctrl := gomock.NewController(t)
			repo := repomocks.NewMockIPermissionRepository(ctrl)
			resources := resourcemocks.NewMockIResourceService(ctrl)
			svc := permissionService{permRepo: repo, resourceSvc: resources}
			p := actionPolicy(domain.Allow, tc.action)
			if tc.denyDelete {
				p.Statement = append(p.Statement, actionPolicy(domain.Deny, "ticket:delete").Statement...)
			}
			repo.EXPECT().CountByService(ctx).Return(map[string]int64{"ticket": 2}, nil)
			resources.EXPECT().ListServices(ctx).Return([]domain.Service{{Code: "ticket", Name: "工单"}}, nil)
			if tc.action == "*" {
				repo.EXPECT().ListAllPermissions(ctx).Return(permissions, tc.fetchErr)
			} else {
				repo.EXPECT().FindByActions(ctx, []string{tc.action}).Return(permissions, tc.fetchErr)
			}
			got, err := svc.GetPolicySummary(ctx, p)
			require.ErrorIs(t, err, tc.fetchErr)
			if tc.fetchErr != nil {
				require.Empty(t, got.Services)
				return
			}
			if !tc.denyDelete {
				require.Len(t, got.Services, 1)
				group := got.Services[0]
				require.Equal(t, "工单", group.ServiceName)
				require.Equal(t, domain.AccessLevelAll, group.Level)
				require.Equal(t, "*", group.ResourceScope)
				require.Equal(t, 2, group.GrantedCount)
				return
			}
			require.Len(t, got.Services, 2)
			actions := map[domain.Effect]string{}
			for _, group := range got.Services {
				require.Equal(t, domain.AccessLevelPartial, group.Level)
				require.Equal(t, 2, group.TotalCount)
				require.Equal(t, 1, group.GrantedCount)
				require.Len(t, group.Actions, 1)
				actions[group.Effect] = group.Actions[0].Code
			}
			require.Equal(t, map[domain.Effect]string{domain.Allow: "ticket:view", domain.Deny: "ticket:delete"}, actions)
		})
	}
}
