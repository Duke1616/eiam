package sdk

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSessionFallbackKeepsExplicitCredentials(t *testing.T) {
	testCases := []struct {
		name        string
		header      string
		withSession bool
		wantStatus  int
	}{
		{"浏览器会话", "", true, http.StatusUnauthorized},
		{"个人令牌优先于浏览器会话", personalTokenHeader, true, http.StatusNoContent},
		{"远程授权头优先于浏览器会话", "Authorization", true, http.StatusNoContent},
		{"没有本地会话时交给远程校验", "", false, http.StatusNoContent},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.GET("/", sessionFallback(func(*gin.Context) bool {
				return tc.withSession
			}, func(c *gin.Context) {
				c.AbortWithStatus(http.StatusUnauthorized)
			}), func(c *gin.Context) {
				c.Status(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				req.Header.Set(tc.header, "explicit-credential")
			}
			res := httptest.NewRecorder()
			router.ServeHTTP(res, req)
			if res.Code != tc.wantStatus {
				t.Fatalf("状态码 = %d，期望 %d", res.Code, tc.wantStatus)
			}
		})
	}
}
