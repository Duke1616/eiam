package sdk

import "github.com/gin-gonic/gin"

const personalTokenHeader = "X-Eiam-Token"

// 本地会话只为没有显式 EIAM 凭据的请求补齐访问令牌。
func sessionFallback(hasSession func(*gin.Context) bool, requireSession gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader(personalTokenHeader) == "" && c.GetHeader("Authorization") == "" && hasSession(c) {
			requireSession(c)
			return
		}
		c.Next()
	}
}
