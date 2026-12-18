package middleware

import (
	"net/http"
	"strings"
	"sync"

	"github.com/Duke1616/eiam/internal/service/discovery"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/gotomicro/ego/core/elog"
	"github.com/spf13/viper"
)

const ctxAuthorizedServiceKey = "_authorized_service_name"

// ServiceTokenRequired 报告是否强制校验服务令牌。
// 未声明 discovery.auth_enabled 时按强制处理，避免缺这一键的部署静默放行。
func ServiceTokenRequired() bool {
	if !viper.IsSet("discovery.auth_enabled") {
		return true
	}
	return viper.GetBool("discovery.auth_enabled")
}

var warnDisabledOnce sync.Once

// ServiceTokenAuth 按 discovery.auth_enabled 决定服务令牌是否强制：关闭时未携带令牌直接放行
// （仅演示环境），携带时仍然校验并绑定服务名，避免演示环境配了令牌却失效时静默失去绑定。
func ServiceTokenAuth(tokenSvc discovery.ITokenService, errBody any) gin.HandlerFunc {
	strict := strictServiceTokenAuth(tokenSvc, errBody)
	if ServiceTokenRequired() {
		return strict
	}

	warnDisabledOnce.Do(func() {
		elog.DefaultLogger.Warn("服务令牌认证已关闭：资产同步与审计上报不校验来源，仅可用于演示环境")
	})

	return func(c *gin.Context) {
		if strings.TrimSpace(c.GetHeader("Authorization")) == "" {
			c.Next()
			return
		}
		strict(c)
	}
}

// strictServiceTokenAuth 校验微服务间通信的 Bearer 服务令牌，并将授权服务名写入 Gin 上下文。
func strictServiceTokenAuth(tokenSvc discovery.ITokenService, errBody any) gin.HandlerFunc {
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
