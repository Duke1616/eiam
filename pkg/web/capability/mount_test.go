package capability

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestMountAndPrivateGroup(t *testing.T) {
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
		g.Identity().GET("/profile", serve)

		priv := g.Private(reg)
		priv.POST("/update",
			priv.Define("修改用户", "edit").Needs("get").Scope(ScopeSystem).NoAudit().AccessScope(pbac.FilterProfile("rows")),
			serve,
			WithCrossTenant(),
			WithName("更新用户接口"),
		)

		priv.POST("/ldap/sync", priv.Sub("ldap", "LDAP管理").Define("同步LDAP", "sync"), serve)
		priv.GET("/roles", priv.For(Model{Service: "iam", Name: "role", Group: "角色管理", Scope: ScopeTenant}).Define("查看角色", "view_roles"), serve)
	})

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

func TestPrivateGroup_PanicsOnMissingCodeOrName(t *testing.T) {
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
					r.Private(reg, "/api/user").POST("/create", reg.Define(tc.desc, tc.code), handler)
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

func (mockPrivHandler) PrivateRoutes(server *PrivateGroup) {
	server.GET("/priv", server.Define("私有资源", "get"), func(c *gin.Context) { c.Status(http.StatusNoContent) })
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

func TestMountHandlers_RejectsNilHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var unassembled *mockPrivHandler

	testCases := []struct {
		name    string
		handler any
		want    string
	}{
		{"未装配的指针处理器", unassembled, "*capability.mockPrivHandler 路由处理器为 nil"},
		{"无类型 nil", nil, "<nil> 路由处理器为 nil"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				panicked := recover()
				require.NotNil(t, panicked, "nil 处理器必须启动即失败")
				require.Contains(t, fmt.Sprint(panicked), tc.want)
			}()
			Mount(gin.New(), MountOptions{Identity: []gin.HandlerFunc{(*gin.Context).Next}, Authorize: []gin.HandlerFunc{(*gin.Context).Next}}, func(r *Routes) {
				r.MountHandlers(tc.handler)
			})
		})
	}
}

func TestMountRejectsMissingMiddleware(t *testing.T) {
	for _, register := range []func(*Routes){
		func(r *Routes) { r.Group("/api").Identity() },
		func(r *Routes) { r.Private(NewRegistry("iam", "user", "用户")) },
		func(r *Routes) { r.AuthorizedWith((*gin.Context).Next) },
	} {
		require.Panics(t, func() { Mount(gin.New(), MountOptions{}, register) })
	}
}

func TestPrivateGroup_SharedCapability(t *testing.T) {
	routes := Collect(func(r *Routes) {
		g := r.Private(NewRegistry("iam", "customer", "客户"))
		view := g.Define("客户台账", "view").Needs("get")
		g.POST("/list", view, (*gin.Context).Next, WithName("管理列表"), WithTenantOverride(), WithCrossTenant(), WithNoAudit())
		g.GET("/detail", view, (*gin.Context).Next)
	})
	testCases := []struct {
		method, path, name string
		override           bool
	}{
		{method: http.MethodPost, path: "/list", name: "管理列表", override: true},
		{method: http.MethodGet, path: "/detail", name: "客户台账"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			info, ok := routes.Lookup(tc.method, tc.path)
			require.True(t, ok)
			require.Equal(t, "iam:customer:view", info.Code)
			require.Equal(t, []string{"iam:customer:get"}, info.Needs)
			require.Equal(t, tc.name, info.Name)
			require.Equal(t, tc.override, info.TenantOverride)
			require.Equal(t, tc.override, info.AllowCrossTenant)
			require.Equal(t, tc.override, info.NoAudit)
		})
	}
}

func TestPrivateGroup_RejectInvalidCapability(t *testing.T) {
	testCases := []struct {
		name    string
		ability *Capability
	}{
		{name: "未声明能力"},
		{name: "空能力对象", ability: &Capability{}},
		{name: "外部注册表", ability: NewRegistry("other", "customer", "客户").Define("查看", "view")},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Panics(t, func() {
				Collect(func(r *Routes) {
					g := r.Private(NewRegistry("iam", "customer", "客户"))
					g.GET("/detail", tc.ability, (*gin.Context).Next)
				})
			})
		})
	}
}
