package ioc

import (
	"net"
	"time"

	auditevt "github.com/Duke1616/eiam/internal/event/audit"
	"github.com/Duke1616/eiam/internal/pkg/middleware"
	"github.com/Duke1616/eiam/internal/service/permission"
	audithdl "github.com/Duke1616/eiam/internal/web/audit"
	"github.com/Duke1616/eiam/internal/web/department"
	"github.com/Duke1616/eiam/internal/web/discovery"
	"github.com/Duke1616/eiam/internal/web/group"
	idhdl "github.com/Duke1616/eiam/internal/web/identity_source"
	idphdl "github.com/Duke1616/eiam/internal/web/idp"
	invitationhdl "github.com/Duke1616/eiam/internal/web/invitation"
	permissionhdl "github.com/Duke1616/eiam/internal/web/permission"
	"github.com/Duke1616/eiam/internal/web/policy"
	rolehdl "github.com/Duke1616/eiam/internal/web/role"
	tenanthdl "github.com/Duke1616/eiam/internal/web/tenant"
	"github.com/Duke1616/eiam/internal/web/user"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/sessionx"
	"github.com/Duke1616/eiam/pkg/web/capability"
	pkgmiddleware "github.com/Duke1616/eiam/pkg/web/middleware"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
	"github.com/gotomicro/ego/server/egin"
	"github.com/redis/go-redis/v9"
	"github.com/spf13/viper"
)

type WebServer struct {
	*egin.Component
	Routes *capability.RouteRegistry
}

type webRoutes func(*capability.Routes)

// 运行服务和离线契约校验必须经过相同的模块装配入口。
func initWebRoutes(userHdl *user.Handler, policyHdl *policy.Handler,
	tenantHdl *tenanthdl.Handler, permissionHdl *permissionhdl.Handler,
	roleHdl *rolehdl.Handler,
	deptHdl *department.Handler, groupHdl *group.Handler,
	identitySourceHdl *idhdl.Handler, invitationHdl *invitationhdl.Handler,
	discoveryHdl *discovery.Handler, auditHdl *audithdl.Handler, idpHdl *idphdl.Handler) webRoutes {
	return func(r *capability.Routes) {
		r.MountHandlers(
			userHdl, policyHdl, tenantHdl, permissionHdl,
			roleHdl, deptHdl, groupHdl, identitySourceHdl,
			invitationHdl, discoveryHdl, auditHdl, idpHdl,
		)
	}
}

func InitGinWebServer(sp session.Provider, listener net.Listener, mdls []gin.HandlerFunc,
	register webRoutes, tenancyBuilder *pkgmiddleware.TenancyBuilder,
	permSvc permission.IPermissionService, auditProd auditevt.IAuditProducer) *WebServer {
	session.SetDefaultProvider(sp)

	server := egin.Load("server.egin").Build(egin.WithListener(listener))
	routes := capability.NewRouteRegistry(server.Engine)
	// 开启 ContextWithFallback：使 ctx.Context.Value() 自动 fallback 到 ctx.Request.Context().Value()
	// 这样 ctxutil.GetTenantID(ctx.Context) 无需 ctx.Set 双通道注入即可正确读取
	server.Engine.ContextWithFallback = true
	server.Use(func(ctx *gin.Context) {
		ctx.Header(TokenCarrierHeader, ConfiguredTokenCarrier().String())
		ctx.Request = ctx.Request.WithContext(
			ctxutil.WithClientInfo(ctx.Request.Context(), ctx.ClientIP(), ctx.Request.UserAgent()),
		)
		ctx.Next()
	})
	server.Use(mdls...)

	identity := []gin.HandlerFunc{
		sessionx.Authenticate(sp, 30*time.Minute),
		tenancyBuilder.Build(),
		pkgmiddleware.TenantOverride(routes),
		middleware.Audit(auditProd, InitAuditMatcher(InitAuditConfig()), routes),
	}
	// 为未匹配路由保留身份链执行，延续全局中间件语义
	server.NoRoute(identity...)
	server.NoMethod(identity...)

	routes.Mount(capability.MountOptions{
		Identity:  identity,
		Authorize: []gin.HandlerFunc{middleware.CheckPermissionWithRoutes(permSvc, routes)},
	}, register)

	return &WebServer{Component: server, Routes: routes}
}

func InitGinMiddlewares(cmd redis.Cmdable) []gin.HandlerFunc {
	// 初始化全局默认限流器基础设施，供各 Handler 显式声明按需使用
	if cmd != nil {
		var cfg pkgmiddleware.Config
		_ = viper.UnmarshalKey("web.ratelimit", &cfg)
		pkgmiddleware.InitDefaultRateLimiter(cmd, cfg)
	}

	return []gin.HandlerFunc{
		pkgmiddleware.NewCorsBuilder().Build(),
		pkgmiddleware.AccessLogger(),
	}
}
