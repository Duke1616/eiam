package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestTenantOverride(t *testing.T) {
	gin.SetMode(gin.TestMode)

	testCases := []struct {
		name           string
		path           string
		originTid      int64
		targetHeader   string
		wantStatus     int
		wantTenantID   int64
		wantOriginTID  int64
		wantHandlerRun bool
	}{
		{
			name:           "未声明TenantOverride的路由直接忽略Header",
			path:           "/api/normal",
			originTid:      2,
			targetHeader:   "99",
			wantStatus:     http.StatusNoContent,
			wantTenantID:   2,
			wantOriginTID:  2,
			wantHandlerRun: true,
		},
		{
			name:           "非超管尝试跨租户覆写被拦截",
			path:           "/api/override",
			originTid:      2,
			targetHeader:   "99",
			wantStatus:     http.StatusForbidden,
			wantHandlerRun: false,
		},
		{
			name:           "超管无目标Header保持系统租户",
			path:           "/api/override",
			originTid:      ctxutil.SystemTenantID,
			wantStatus:     http.StatusNoContent,
			wantTenantID:   ctxutil.SystemTenantID,
			wantOriginTID:  ctxutil.SystemTenantID,
			wantHandlerRun: true,
		},
		{
			name:           "超管合法跨租户覆写保留originTenantID",
			path:           "/api/override",
			originTid:      ctxutil.SystemTenantID,
			targetHeader:   "88",
			wantStatus:     http.StatusNoContent,
			wantTenantID:   88,
			wantOriginTID:  ctxutil.SystemTenantID,
			wantHandlerRun: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			engine := gin.New()
			routes := capability.NewRouteRegistry(engine)
			reg := capability.NewRegistry("iam", "tenant", "租户管理")

			var gotTenantID, gotOriginTID int64
			var handlerRun bool

			routes.Mount(
				capability.MountOptions{
					Authorize: []gin.HandlerFunc{(*gin.Context).Next},
					Identity: []gin.HandlerFunc{
						func(c *gin.Context) {
							ctx := ctxutil.WithUserInfo(c.Request.Context(), 10, tc.originTid, "tester")
							c.Request = c.Request.WithContext(ctx)
							c.Next()
						},
						TenantOverride(routes),
					},
				},
				func(r *capability.Routes) {
					priv := r.Private(reg, "/api")
					serve := func(c *gin.Context) {
						handlerRun = true
						gotTenantID = ctxutil.GetTenantID(c.Request.Context()).Int64()
						gotOriginTID = ctxutil.GetOriginTenantID(c.Request.Context()).Int64()
						c.Status(http.StatusNoContent)
					}
					priv.GET("/normal", priv.Define("普通路由", "normal"), serve)
					priv.GET("/override",
						priv.Define("跨租户路由", "override"),
						serve,
						capability.WithTenantOverride(),
					)
				},
			)

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.targetHeader != "" {
				req.Header.Set(ActiveTenantHeaderKey, tc.targetHeader)
			}
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)

			require.Equal(t, tc.wantStatus, resp.Code)
			require.Equal(t, tc.wantHandlerRun, handlerRun)
			if tc.wantHandlerRun {
				require.Equal(t, tc.wantTenantID, gotTenantID)
				require.Equal(t, tc.wantOriginTID, gotOriginTID)
			}
		})
	}
}
