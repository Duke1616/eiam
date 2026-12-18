package middleware

import (
	"github.com/Duke1616/eiam/pkg/pbac"
	"net/http"
	"net/http/httptest"
	"testing"

	permissionmocks "github.com/Duke1616/eiam/internal/service/permission/mocks"
	sessionmocks "github.com/Duke1616/eiam/internal/test/mocks"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestCheckPermissionUsesEndpointMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctrl := gomock.NewController(t)
	provider := sessionmocks.NewMockProvider(ctrl)
	provider.EXPECT().Get(gomock.Any()).Return(session.NewMemorySession(session.Claims{
		Data: map[string]string{"username": "alice"},
	}), nil).Times(3)
	session.SetDefaultProvider(provider)
	t.Cleanup(func() { session.SetDefaultProvider(nil) })

	svc := permissionmocks.NewMockIPermissionService(ctrl)
	svc.EXPECT().CheckAPIDecision(gomock.Any(), "alice", "iam", http.MethodGet, "/items/:id").Return(pbac.Decision{Allowed: true}, nil)
	svc.EXPECT().CheckAPIDecision(gomock.Any(), "alice", "task", http.MethodPost, "/items/:id").Return(pbac.Decision{}, nil)
	engine := gin.New()
	routes := capability.NewRouteRegistry(engine)
	authorize := CheckPermissionWithRoutes(svc, routes)
	shared := func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) }
	routes.Mount(capability.MountOptions{Authorize: []gin.HandlerFunc{authorize}}, func(r *capability.Routes) {
		items := r.Private(capability.NewRegistry("iam", "items", "资源"), "/items")
		items.GET("/:id", items.Define("查看", "get"), shared)
		tasks := r.Private(capability.NewRegistry("task", "items", "任务"), "/items")
		tasks.POST("/:id", tasks.Define("修改", "edit"), shared)
	})
	// 手动挂载一个未绑定能力的受保护路由，验证 fail-closed 拦截
	engine.GET("/undeclared", authorize, shared)

	testCases := []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/items/42", http.StatusNoContent},
		{http.MethodPost, "/items/42", http.StatusForbidden},
		{http.MethodGet, "/undeclared", http.StatusForbidden},
	}
	for _, tc := range testCases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, nil))
			require.Equal(t, tc.status, response.Code)
		})
	}
}
