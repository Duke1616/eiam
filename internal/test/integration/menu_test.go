package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/service/permission"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/internal/service/role"
	"github.com/Duke1616/eiam/internal/service/tenant"
	testioc "github.com/Duke1616/eiam/internal/test/ioc"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/casbin/casbin/v2"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"go.uber.org/mock/gomock"
	"gorm.io/gorm"
)

type MenuTreeSuite struct {
	suite.Suite

	db       *gorm.DB
	enforcer *casbin.SyncedEnforcer
	ctrl     *gomock.Controller

	permSvc     permission.IPermissionService
	tenantSvc   tenant.ITenantService
	resourceSvc resource.IResourceService
	roleSvc     role.IRoleService

	// 测试元数据
	testUid int64
}

func (s *MenuTreeSuite) SetupSuite() {
	dir, _ := os.Getwd()
	viper.SetConfigFile(filepath.Join(dir, "../config/config.yaml"))
	err := viper.ReadInConfig()
	s.Require().NoError(err)

	deps, err := testioc.InitPermissionSuiteDeps()
	s.Require().NoError(err)

	s.db = deps.DB
	s.enforcer = deps.Enforcer
	s.permSvc = deps.PermSvc
	s.tenantSvc = deps.TenantSvc
	s.resourceSvc = deps.ResourceSvc
	s.roleSvc = deps.RoleSvc
	s.ctrl = gomock.NewController(s.T())

	s.testUid = 12345
}

func (s *MenuTreeSuite) TearDownSubTest() {
	s.clearAll()
}

func (s *MenuTreeSuite) TearDownTest() {
	s.clearAll()
}

func (s *MenuTreeSuite) ensureAdminRole(ctx context.Context) {
	_, _ = s.roleSvc.Create(ctx, domain.Role{Code: "admin", Name: "系统管理员"})
}

func (s *MenuTreeSuite) TestGetAuthorizedMenus() {
	testCases := []struct {
		name   string
		before func(ctx context.Context)
		verify func(t *testing.T, menus domain.MenuTree)
	}{
		{
			name: "场景1: 用户拥有全量菜单权限 -> 预期可见完整树",
			before: func(ctx context.Context) {
				testMenus := []*domain.Menu{
					{
						Name: "系统管理", Path: "/system",
						Children: []*domain.Menu{
							{Name: "用户管理", Path: "/system/user"},
							{Name: "角色管理", Path: "/system/role"},
						},
					},
				}
				err := s.resourceSvc.SyncMenus(ctx, testMenus)
				require.NoError(s.T(), err)

				_, err = s.roleSvc.Create(ctx, domain.Role{
					Code: "all_viewer",
					InlinePolicies: []domain.Policy{
						{
							Code:      "all_allow",
							Statement: []domain.Statement{{Effect: domain.Allow, Resource: []string{"*"}, Action: []string{"*"}}},
						},
					},
				})
				require.NoError(s.T(), err)
				_, err = s.permSvc.AssignRoleToUser(ctx, fmt.Sprintf("user_%d", s.testUid), "all_viewer")
				require.NoError(s.T(), err)
			},
			verify: func(t *testing.T, menus domain.MenuTree) {
				require.Len(t, menus, 1)
				assert.Equal(t, "系统管理", menus[0].Name)
				assert.Len(t, menus[0].Children, 2)
			},
		},
		{
			name: "场景2: 用户仅拥有部分子菜单权限 -> 预期父菜单保留，子菜单按需过滤",
			before: func(ctx context.Context) {
				testMenus := []*domain.Menu{
					{
						Name: "资产中心", Path: "/asset",
						Children: []*domain.Menu{
							{Name: "服务器", Path: "/asset/server"},
							{Name: "数据库", Path: "/asset/db"},
						},
					},
				}
				err := s.resourceSvc.SyncMenus(ctx, testMenus)
				require.NoError(s.T(), err)

				p1, _ := s.permSvc.CreatePermission(ctx, domain.Permission{Code: "p1", Name: "权限1"})
				_ = s.permSvc.BindResourcesToPermission(ctx, p1, "p1", []string{"eiam:menu:服务器"})

				p2, _ := s.permSvc.CreatePermission(ctx, domain.Permission{Code: "p2", Name: "权限2"})
				_ = s.permSvc.BindResourcesToPermission(ctx, p2, "p2", []string{"eiam:menu:数据库"})

				_, err = s.roleSvc.Create(ctx, domain.Role{
					Code: "server_viewer",
					InlinePolicies: []domain.Policy{
						{
							Code: "p1_allow",
							Statement: []domain.Statement{
								{Effect: domain.Allow, Resource: []string{"*"}, Action: []string{"p1"}},
							},
						},
					},
				})
				require.NoError(s.T(), err)
				_, err = s.permSvc.AssignRoleToUser(ctx, fmt.Sprintf("user_%d", s.testUid), "server_viewer")
				require.NoError(s.T(), err)
			},
			verify: func(t *testing.T, menus domain.MenuTree) {
				require.Len(t, menus, 1)
				assert.Equal(t, "资产中心", menus[0].Name)
				assert.Len(t, menus[0].Children, 1)
				assert.Equal(t, "服务器", menus[0].Children[0].Name)
			},
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			defer s.clearAll()

			s.ensureAdminRole(context.Background())

			seedActiveUser(s.T(), s.db, s.testUid, fmt.Sprintf("user_%d", s.testUid))
			tid, err := s.tenantSvc.CreateTenant(context.Background(), "测试中心", "test-center", fmt.Sprintf("user_%d", s.testUid), s.testUid)
			require.NoError(s.T(), err)
			ctx := ctxutil.WithTenantID(context.Background(), tid)
			ctx = ctxutil.WithUserID(ctx, s.testUid)

			tc.before(ctx)
			menus, err := s.permSvc.GetAuthorizedMenus(ctx, fmt.Sprintf("user_%d", s.testUid))
			require.NoError(s.T(), err)

			tc.verify(s.T(), menus)
		})
	}
}

func (s *MenuTreeSuite) TestGetMenusByURNs() {
	testCases := []struct {
		name   string
		before func(ctx context.Context)
		urns   []string
		verify func(t *testing.T, menus []domain.Menu)
	}{
		{
			name: "场景1: 批量根据 URN 获取菜单成功",
			before: func(ctx context.Context) {
				testMenus := []*domain.Menu{
					{Name: "用户管理", Path: "/system/user"},
					{Name: "角色管理", Path: "/system/role"},
					{Name: "部门管理", Path: "/system/dept"},
				}
				err := s.resourceSvc.SyncMenus(ctx, testMenus)
				require.NoError(s.T(), err)
			},
			urns: []string{"eiam:menu:用户管理", "eiam:menu:角色管理"},
			verify: func(t *testing.T, menus []domain.Menu) {
				require.Len(t, menus, 2)
				names := []string{menus[0].Name, menus[1].Name}
				assert.Contains(t, names, "用户管理")
				assert.Contains(t, names, "角色管理")
			},
		},
		{
			name: "场景2: 传入空 URN 列表返回空",
			before: func(ctx context.Context) {
			},
			urns: []string{},
			verify: func(t *testing.T, menus []domain.Menu) {
				assert.Empty(t, menus)
			},
		},
	}

	for _, tc := range testCases {
		s.Run(tc.name, func() {
			defer s.clearAll()
			s.ensureAdminRole(context.Background())

			seedActiveUser(s.T(), s.db, s.testUid, fmt.Sprintf("user_%d", s.testUid))
			tid, err := s.tenantSvc.CreateTenant(context.Background(), "测试中心", "test-center", fmt.Sprintf("user_%d", s.testUid), s.testUid)
			require.NoError(s.T(), err)
			ctx := ctxutil.WithTenantID(context.Background(), tid)

			tc.before(ctx)
			menus, err := s.permSvc.GetMenusByURNs(ctx, tc.urns)
			require.NoError(s.T(), err)

			tc.verify(s.T(), menus)
		})
	}
}

func (s *MenuTreeSuite) clearAll() {
	s.db.Exec("DELETE FROM `tenant`")
	s.db.Exec("DELETE FROM `membership`")
	s.db.Exec("DELETE FROM `role`")
	s.db.Exec("DELETE FROM `policy`")
	s.db.Exec("DELETE FROM `policy_assignment`")
	s.db.Exec("DELETE FROM `api`")
	s.db.Exec("DELETE FROM `permission`")
	s.db.Exec("DELETE FROM `permission_binding`")
	s.db.Exec("DELETE FROM `casbin_rule`")
	s.db.Exec("DELETE FROM `menu`")
}

func TestMenuTreeSuite(t *testing.T) {
	suite.Run(t, new(MenuTreeSuite))
}
