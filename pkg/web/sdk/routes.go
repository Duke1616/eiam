package sdk

import (
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/gin-gonic/gin"
)

// Routes 为业务模块提供已装配好鉴权的路由组，直接复用 capability.Routes 统一契约。
type Routes = capability.Routes

// MountRoutes 在启动期注册路由，并封存返回给资产同步使用的同一份注册表。
// 需要应用于所有路由的 Gin 中间件应在调用 MountRoutes 前挂载。
func (s *SDK) MountRoutes(engine *gin.Engine, register func(*Routes)) *capability.RouteRegistry {
	registry := capability.NewRouteRegistry(engine)
	return registry.Mount(
		capability.MountOptions{
			Authenticated: []gin.HandlerFunc{s.CheckLogin()},
			Authorize:     []gin.HandlerFunc{s.AuthorizeWithRoutes(registry)},
		},
		register,
	)
}
