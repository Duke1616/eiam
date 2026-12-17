package capability

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouteRegistryMatchesRequestsAndAssets(t *testing.T) {
	setupTest()
	engine := gin.New()
	routes := NewRouteRegistry(engine)
	reg := NewRegistry("task", "manager", "任务管理")
	shared := func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) }
	group := routes.Group("/api", func(ctx *gin.Context) {
		if info, ok := routes.LookupRequest(ctx); ok {
			ctx.Header("Test-Action", info.Code)
		}
	}).Group("/tasks/")
	group.requireBinding = true
	testCases := []struct {
		method, relativePath, template, requestPath, action string
		noAudit                                             bool
	}{
		{http.MethodGet, "/:id", "/api/tasks/:id", "/api/tasks/42", "get", false},
		{http.MethodPost, "/:id", "/api/tasks/:id", "/api/tasks/42", "update", true},
		{http.MethodGet, "", "/api/tasks/", "/api/tasks/", "list", false},
		{http.MethodGet, "/stats/", "/api/tasks/stats/", "/api/tasks/stats/", "stats", false},
	}
	for _, tc := range testCases {
		binding := reg.Define(tc.action, tc.action).Route()
		if tc.noAudit {
			binding.NoAudit()
		}
		group.Handle(tc.method, tc.relativePath, shared, binding)
	}
	account := routes.Group("/account", func(ctx *gin.Context) { ctx.Header("Test-Group", "account") })
	account.GET("/plain", shared)
	account.GET("/tracked", shared, reg.Define("追踪资源", "tracked").Route())
	require.PanicsWithValue(t, "GET /api/tasks/missing 必须声明恰好一个有效的能力绑定", func() {
		group.GET("/missing", shared)
	})
	require.Panics(t, func() { account.GET("/invalid", shared, nil) })
	require.Len(t, engine.Routes(), len(testCases)+2)
	routes.Seal()
	for _, path := range []string{"/account/plain", "/account/tracked"} {
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusNoContent, response.Code)
		require.Equal(t, "account", response.Header().Get("Test-Group"))
	}

	other := NewRouteRegistry(gin.New())
	other.Group("/api/tasks").GET("/:id", shared, reg.Define("别名", "other").Route())
	other.Seal()
	otherInfo, ok := other.Lookup(http.MethodGet, "/api/tasks/:id")
	require.True(t, ok)
	require.Equal(t, "task:manager:other", otherInfo.Code)

	assets := NewCollector().Collect(WithRouteRegistry(routes), WithAPIPathPrefix("/gateway")).APIs
	require.Len(t, assets, len(testCases)+1)
	_, found := routes.Lookup(http.MethodGet, "/account/plain")
	require.False(t, found)
	_, found = routes.Lookup(http.MethodGet, "/account/tracked")
	require.True(t, found)
	for _, tc := range testCases {
		t.Run(tc.method+" "+tc.template, func(t *testing.T) {
			info, ok := routes.Lookup(tc.method, tc.template)
			require.True(t, ok)
			assert.Equal(t, "task:manager:"+tc.action, info.Code)
			assert.Equal(t, tc.noAudit, info.NoAudit)
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.requestPath, nil))
			assert.Equal(t, http.StatusNoContent, recorder.Code)
			assert.Equal(t, info.Code, recorder.Header().Get("Test-Action"))
			info.Path = "/gateway" + tc.template
			assert.Contains(t, assets, info)
		})
	}
	require.Panics(t, func() { group.GET("/late", shared, reg.Define("延迟注册", "late").Route()) })
}
