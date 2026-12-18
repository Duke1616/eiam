package capability

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestMountAndProtectedGroup(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var steps []string
	step := func(name string) gin.HandlerFunc {
		return func(c *gin.Context) {
			steps = append(steps, name)
			c.Next()
		}
	}

	engine := gin.New()
	reg := NewRegistry("iam", "user", "用户管理")
	identity := []gin.HandlerFunc{step("identity")}
	engine.NoRoute(identity...)
	engine.NoMethod(identity...)
	routes := Mount(engine, MountOptions{
		Identity:  identity,
		Authorize: []gin.HandlerFunc{step("authorize")},
	}, func(r *Routes) {
		g := r.Group("/api/user")
		serve := func(c *gin.Context) {
			steps = append(steps, "handler")
			c.Status(http.StatusNoContent)
		}

		g.Public().GET("/public", serve)
		g.Authenticated().GET("/profile", serve)

		priv := g.Protected(reg)
		priv.POST("/update", "edit", "修改用户", serve).
			Needs("get").
			Scope(ScopeSystem).
			NoAudit().
			AllowCrossTenant().
			AccessScope(pbac.FilterProfile("rows")).
			Name("更新用户接口")

		priv.Sub("ldap", "LDAP管理").POST("/ldap/sync", "sync", "同步LDAP", serve)
		priv.For(Model{Service: "iam", Name: "role", Group: "角色管理", Scope: ScopeTenant}).
			GET("/roles", "view_roles", "查看角色", serve)
	})

	// 1. 验证链式 RouteSpec 实时同步到了 RouteRegistry
	editInfo, ok := routes.Lookup(http.MethodPost, "/api/user/update")
	require.True(t, ok)
	require.Equal(t, "iam:user:edit", editInfo.Code)
	require.Equal(t, "更新用户接口", editInfo.Name)
	require.Equal(t, []string{"iam:user:get"}, editInfo.Needs)
	require.True(t, editInfo.NoAudit)
	require.True(t, editInfo.AllowCrossTenant)
	require.Equal(t, pbac.FilterProfile("rows"), editInfo.FilterProfile)

	perm, found := reg.GetPermission("iam:user:edit")
	require.True(t, found)
	require.Equal(t, ScopeSystem, perm.Scope)
	require.True(t, perm.NoAudit)

	// 2. 验证 Sub 和 For 派生命名空间
	ldapInfo, ok := routes.Lookup(http.MethodPost, "/api/user/ldap/sync")
	require.True(t, ok)
	require.Equal(t, "iam:ldap:sync", ldapInfo.Code)
	require.Equal(t, "用户管理/LDAP管理", ldapInfo.Group)

	roleInfo, ok := routes.Lookup(http.MethodGet, "/api/user/roles")
	require.True(t, ok)
	require.Equal(t, "iam:role:view_roles", roleInfo.Code)
	require.Equal(t, "角色管理", roleInfo.Group)

	// 3. 验证三层路由中间件执行链
	testCases := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantSteps  []string
	}{
		{"公开路由", http.MethodGet, "/api/user/public", http.StatusNoContent, []string{"handler"}},
		{"仅登录路由", http.MethodGet, "/api/user/profile", http.StatusNoContent, []string{"identity", "handler"}},
		{"受控路由", http.MethodPost, "/api/user/update", http.StatusNoContent, []string{"identity", "authorize", "handler"}},
		{"未匹配路由", http.MethodGet, "/api/user/missing", http.StatusNotFound, []string{"identity"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			steps = nil
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, httptest.NewRequest(tc.method, tc.path, nil))
			require.Equal(t, tc.wantStatus, resp.Code)
			require.Equal(t, tc.wantSteps, steps)
		})
	}
}

func TestProtectedGroup_PanicsOnMissingCodeOrName(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := NewRegistry("iam", "user", "用户管理")
	handler := func(c *gin.Context) { c.Status(http.StatusNoContent) }

	testCases := []struct {
		name string
		code string
		desc string
	}{
		{"缺少能力码", "", "创建用户"},
		{"缺少能力名称", "add", ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			engine := gin.New()
			require.Panics(t, func() {
				Mount(engine, MountOptions{Identity: []gin.HandlerFunc{(*gin.Context).Next}, Authorize: []gin.HandlerFunc{(*gin.Context).Next}}, func(r *Routes) {
					r.Protected(reg, "/api/user").POST("/create", tc.code, tc.desc, handler)
				})
			})
		})
	}
}

type mockPubHandler struct{}

func (mockPubHandler) PublicRoutes(server gin.IRouter) {
	server.GET("/pub", func(c *gin.Context) { c.Status(http.StatusNoContent) })
}

type mockPrivHandler struct {
	IRegistry
}

func (mockPrivHandler) PrivateRoutes(server *ProtectedGroup) {
	server.GET("/priv", "get", "私有资源", func(c *gin.Context) { c.Status(http.StatusNoContent) })
}

func TestMountHandlers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	privHdl := mockPrivHandler{IRegistry: NewRegistry("iam", "demo", "示例")}

	routes := Mount(engine, MountOptions{Identity: []gin.HandlerFunc{(*gin.Context).Next}, Authorize: []gin.HandlerFunc{(*gin.Context).Next}}, func(r *Routes) {
		r.MountHandlers(mockPubHandler{}, privHdl)
	})

	info, ok := routes.Lookup(http.MethodGet, "/priv")
	require.True(t, ok)
	require.Equal(t, "iam:demo:get", info.Code)

	require.Panics(t, func() {
		Mount(gin.New(), MountOptions{Identity: []gin.HandlerFunc{(*gin.Context).Next}, Authorize: []gin.HandlerFunc{(*gin.Context).Next}}, func(r *Routes) {
			r.MountHandlers(struct{}{})
		})
	})
}

func TestMountRejectsMissingMiddleware(t *testing.T) {
	for _, register := range []func(*Routes){
		func(r *Routes) { r.Group("/api").Authenticated() },
		func(r *Routes) { r.Protected(NewRegistry("iam", "user", "用户")) },
		func(r *Routes) { r.AuthorizedWith((*gin.Context).Next) },
	} {
		require.Panics(t, func() { Mount(gin.New(), MountOptions{}, register) })
	}
}
