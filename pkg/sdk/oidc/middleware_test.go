package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ecodeclub/ginx/session"
	ginRedis "github.com/ecodeclub/ginx/session/redis"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestMiddlewareChecksUnexpiredAccessTokenOnline(t *testing.T) {
	testCases := []struct {
		name       string
		onlineCode int
		onlineBody string
		wantCode   int
	}{
		{"有效会话通过", http.StatusOK, `{"sub":"7","tenant_id":3}`, http.StatusNoContent},
		{"已吊销令牌被拒绝", http.StatusUnauthorized, `{"error":"invalid_token"}`, http.StatusUnauthorized},
		{"在线身份不匹配时拒绝", http.StatusOK, `{"sub":"8","tenant_id":3}`, http.StatusUnauthorized},
		{"鉴权服务异常时拒绝", http.StatusBadGateway, "", http.StatusServiceUnavailable},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/userinfo" || r.Header.Get("Authorization") != "Bearer access-token" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(tc.onlineCode)
				_, _ = w.Write([]byte(tc.onlineBody))
			}))
			defer idp.Close()
			client := newOIDCClient(Config{IssuerURL: idp.URL})
			sdk := &SDK{
				client: client,
				sessions: &sessionProvider{
					SessionProvider: &ginRedis.SessionProvider{},
					client:          client,
				},
			}

			ctx := context.Background()
			sess := session.NewMemorySession(session.Claims{
				Uid: 7, Expiration: time.Now().Add(time.Hour).UnixMilli(),
				Data: map[string]string{"username": "alice", "tenant_id": "3"},
			})
			require.NoError(t, sess.Set(ctx, accessTokenKey, "access-token"))
			require.NoError(t, sess.Set(ctx, tokenExpiryKey, time.Now().Add(time.Hour).Unix()))
			router := gin.New()
			router.Use(func(c *gin.Context) { c.Set(session.CtxSessionKey, sess) })
			router.GET("/", sdk.Middleware(), func(c *gin.Context) { c.Status(http.StatusNoContent) })

			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/", nil))
			require.Equal(t, tc.wantCode, resp.Code)
		})
	}
}
