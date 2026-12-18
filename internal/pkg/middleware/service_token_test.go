package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type stubTokenService struct {
	tokens map[string]string
}

func (s *stubTokenService) GenerateToken(ctx context.Context, serviceName string) (string, error) {
	return "eiam_sct_" + serviceName, nil
}

func (s *stubTokenService) VerifyToken(ctx context.Context, token string) (string, error) {
	name, ok := s.tokens[token]
	if !ok {
		return "", errors.New("无效令牌")
	}
	return name, nil
}

func TestServiceTokenAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tokenSvc := &stubTokenService{tokens: map[string]string{"eiam_sct_etask": "etask"}}

	testCases := []struct {
		name        string
		configured  bool
		enabled     bool
		authHeader  string
		wantStatus  int
		wantService string
	}{
		{"未声明配置键时强制校验", false, false, "", http.StatusUnauthorized, ""},
		{"开启时缺少令牌", true, true, "", http.StatusUnauthorized, ""},
		{"开启时令牌无效", true, true, "Bearer bad", http.StatusUnauthorized, ""},
		{"开启时令牌有效", true, true, "Bearer eiam_sct_etask", http.StatusNoContent, "etask"},
		{"关闭时缺少令牌直接放行", true, false, "", http.StatusNoContent, ""},
		{"关闭时令牌无效仍拒绝", true, false, "Bearer bad", http.StatusUnauthorized, ""},
		{"关闭时令牌有效仍绑定服务名", true, false, "Bearer eiam_sct_etask", http.StatusNoContent, "etask"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			t.Cleanup(viper.Reset)
			if tc.configured {
				viper.Set("discovery.auth_enabled", tc.enabled)
			}

			var gotService string
			engine := gin.New()
			engine.POST("/sync", ServiceTokenAuth(tokenSvc, nil), func(c *gin.Context) {
				gotService, _ = AuthorizedService(c)
				c.Status(http.StatusNoContent)
			})

			req := httptest.NewRequest(http.MethodPost, "/sync", nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)

			require.Equal(t, tc.wantStatus, resp.Code)
			require.Equal(t, tc.wantService, gotService)
		})
	}
}
