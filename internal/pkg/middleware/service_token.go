package middleware

import (
	"net/http"
	"strings"

	"github.com/Duke1616/eiam/internal/service/discovery"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
)

const ctxAuthorizedServiceKey = "_authorized_service_name"

// ServiceTokenAuth 校验微服务间通信的 Bearer 服务令牌，并将授权服务名写入 Gin 上下文。
func ServiceTokenAuth(tokenSvc discovery.ITokenService, errBody any) gin.HandlerFunc {
	if errBody == nil {
		errBody = ginx.Result{Code: http.StatusUnauthorized, Msg: "缺少或无效的服务认证令牌"}
	}
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		token, ok := strings.CutPrefix(authHeader, "Bearer ")
		token = strings.TrimSpace(token)
		if !ok || token == "" || tokenSvc == nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, errBody)
			return
		}

		serviceName, err := tokenSvc.VerifyToken(c.Request.Context(), token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, errBody)
			return
		}

		c.Set(ctxAuthorizedServiceKey, serviceName)
		c.Next()
	}
}

// AuthorizedService 从 Gin 上下文读取经 ServiceTokenAuth 校验通过的服务名。
func AuthorizedService(c *gin.Context) (string, bool) {
	raw, ok := c.Get(ctxAuthorizedServiceKey)
	if !ok {
		return "", false
	}
	name, ok := raw.(string)
	return name, ok && name != ""
}
