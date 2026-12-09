package oidc

import (
	"errors"
	"net/http"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/ecodeclub/ginx/gctx"
	"github.com/gin-gonic/gin"
)

// HasSessionCookie 用于同时接受浏览器会话与其他身份凭据的接入方选路。
func (s *SDK) HasSessionCookie(c *gin.Context) bool {
	value, err := c.Cookie(s.cfg.CookieName)
	return s.cfg.TokenCarrier != "header" && err == nil && value != ""
}

// Middleware 校验当前会话，并在请求上下文中设置已验证的身份。
func (s *SDK) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		sess, err := s.sessions.signedSession(&gctx.Context{Context: c})
		if err != nil {
			rejectSession(c, err)
			return
		}

		claims := sess.Claims()
		username := claims.Get("username").StringOrDefault("")
		tenantID, _ := claims.Get("tenant_id").AsInt64()
		if claims.Uid <= 0 || tenantID <= 0 || username == "" {
			rejectSession(c, errInvalidSession)
			return
		}

		token, err := s.sessions.accessToken(ctx, sess)
		if err != nil {
			rejectSession(c, err)
			return
		}
		c.Request.Header.Set("Authorization", "Bearer "+token)
		c.Request = c.Request.WithContext(ctxutil.WithUserInfo(ctx, claims.Uid, tenantID, username))
		c.Set("uid", claims.Uid)
		c.Set("username", username)
		c.Set("tenant_id", tenantID)
		c.Set("name", claims.Get("name").StringOrDefault(""))
		c.Next()
	}
}

func rejectSession(c *gin.Context, err error) {
	if errors.Is(err, errInvalidSession) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"code": 401, "msg": "未登录或会话已过期"})
		return
	}
	c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"code": 503, "msg": "会话服务暂不可用"})
}
