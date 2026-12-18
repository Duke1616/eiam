package ioc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestLocalWebRouteGroups(t *testing.T) {
	engine := gin.New()
	registry := capability.NewRouteRegistry(engine)
	var executed []string
	step := func(name string) gin.HandlerFunc {
		return func(c *gin.Context) {
			executed = append(executed, name)
			c.Next()
		}
	}
	serve := func(c *gin.Context) {
		executed = append(executed, "业务")
		c.Status(http.StatusNoContent)
	}
	capabilities := capability.NewRegistry("iam", "test", "测试模块")
	identity := []gin.HandlerFunc{step("会话校验"), step("租户身份"), step("审计")}
	engine.NoRoute(identity...)
	engine.NoMethod(identity...)
	registry.Mount(
		capability.MountOptions{
			Identity:  identity,
			Authorize: []gin.HandlerFunc{step("授权")},
		},
		func(r *capability.Routes) {
			r.Public().GET("/public", serve)
			r.Identity().GET("/profile", serve, capabilities.Define("资料", "profile").NoSync().Route())
			r.Private(capabilities).GET("/private/:id", capabilities.Define("资源", "detail"), serve)
		},
	)

	info, found := registry.Lookup(http.MethodGet, "/profile")
	require.True(t, found)
	require.Equal(t, "iam:test:profile", info.Code)

	testCases := []struct {
		name   string
		path   string
		status int
		steps  []string
	}{
		{"公开路由不进入身份链", "/public", http.StatusNoContent, []string{"业务"}},
		{"仅身份路由跳过权限判定", "/profile", http.StatusNoContent, []string{"会话校验", "租户身份", "审计", "业务"}},
		{"受保护路由继承身份链", "/private/7", http.StatusNoContent, []string{"会话校验", "租户身份", "审计", "授权", "业务"}},
		{"未匹配路由保留原有身份链", "/missing", http.StatusNotFound, []string{"会话校验", "租户身份", "审计"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			executed = nil
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, tc.status, resp.Code)
			require.Equal(t, tc.steps, executed)
		})
	}
}
