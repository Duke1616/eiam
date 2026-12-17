package sdk

import "github.com/gin-gonic/gin"

const personalTokenHeader = "X-Eiam-Token"

// SessionFallback 仅在请求未携带显式 EIAM 凭据且本地会话存在时，调用 requireSession 补齐访问令牌。
// 可直接作为前置中间件传给 routes.AuthorizedWith(sdk.SessionFallback(...))。
func SessionFallback(hasSession func(*gin.Context) bool, requireSession gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader(personalTokenHeader) == "" && c.GetHeader("Authorization") == "" && hasSession(c) {
			requireSession(c)
			return
		}
		c.Next()
	}
}
