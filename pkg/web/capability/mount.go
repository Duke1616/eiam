package capability

import (
	"fmt"
	"net/http"

	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/gin-gonic/gin"
)

// MountOptions 配置统一路由装配的中间件流水线。
type MountOptions struct {
	// Authenticated 仅登录路由使用的身份校验中间件；为空时自动复用 Identity。
	Authenticated []gin.HandlerFunc
	// Identity 受控路由前置的身份认证/上下文注入中间件链（如本地会话、租户、审计）。
	Identity []gin.HandlerFunc
	// Authorize 受控路由在 Identity 之后追加的权限校验中间件。
	Authorize []gin.HandlerFunc
	// IncludeUnmatchedIdentity 为未匹配路由 (NoRoute/NoMethod) 保留 Identity 链执行。
	IncludeUnmatchedIdentity bool
}

// Collect 使用独立引擎采集声明，避免离线装配的路由被挂到服务端。
func Collect(register func(*Routes)) *RouteRegistry {
	deny := []gin.HandlerFunc{func(c *gin.Context) { c.AbortWithStatus(http.StatusForbidden) }}
	return Mount(gin.New(), MountOptions{Identity: deny, Authorize: deny}, register)
}

// Mount 创建能力路由注册表、按统一分层装配路由并自动封存。
func Mount(engine *gin.Engine, opts MountOptions, register func(*Routes)) *RouteRegistry {
	return NewRouteRegistry(engine).Mount(opts, register)
}

// Mount 使用当前注册表按统一分层装配路由，并在回调完成后封存。
func (r *RouteRegistry) Mount(opts MountOptions, register func(*Routes)) *RouteRegistry {
	if r.sealed {
		panic("能力路由注册表已封存")
	}
	if register == nil {
		panic("路由注册回调不能为空")
	}

	assertHandlersNotNil("仅登录中间件", opts.Authenticated)
	assertHandlersNotNil("身份中间件", opts.Identity)
	assertHandlersNotNil("授权中间件", opts.Authorize)

	authMiddlewares := opts.Authenticated
	if len(authMiddlewares) == 0 {
		authMiddlewares = opts.Identity
	}

	if opts.IncludeUnmatchedIdentity && len(opts.Identity) > 0 {
		r.engine.NoRoute(opts.Identity...)
		r.engine.NoMethod(opts.Identity...)
	}

	authenticated := r.Group("", authMiddlewares...)
	authorizedChain := make([]gin.HandlerFunc, 0, len(opts.Identity)+len(opts.Authorize))
	authorizedChain = append(authorizedChain, opts.Identity...)
	authorizedChain = append(authorizedChain, opts.Authorize...)
	authorized := r.Group("", authorizedChain...)
	authorized.requireBinding = true

	routes := &Routes{
		registry:          r,
		public:            r.engine.Group(""),
		authenticated:     authenticated,
		hasAuthentication: len(authMiddlewares) > 0,
		authorized:        authorized,
		identity:          opts.Identity,
		authorize:         opts.Authorize,
	}
	register(routes)
	r.Seal()
	return r
}

func assertHandlersNotNil(label string, handlers []gin.HandlerFunc) {
	for _, h := range handlers {
		if h == nil {
			panic(label + "不能为空")
		}
	}
}

// Routes 为业务模块提供统一的 Public / Authenticated / Authorized 三层路由入口。
type Routes struct {
	hasAuthentication bool
	registry          *RouteRegistry
	public            *gin.RouterGroup
	authenticated     *RouteGroup
	authorized        *RouteGroup
	identity          []gin.HandlerFunc
	authorize         []gin.HandlerFunc
}

// Public 返回无需身份凭据的公开路由组。
func (r *Routes) Public() *gin.RouterGroup {
	return r.public
}

// Authenticated 返回仅校验身份上下文、不强制能力绑定的路由组。
func (r *Routes) Authenticated() *RouteGroup {
	if !r.hasAuthentication {
		panic("登录路由缺少身份中间件")
	}
	return r.authenticated
}

// Authorized 返回强制要求显式能力绑定的受控路由组。
func (r *Routes) Authorized() *RouteGroup {
	if len(r.authorize) == 0 {
		panic("受控路由缺少授权中间件")
	}
	return r.authorized
}

// AuthorizedWith 在 Identity 链之后、Authorize 之前插入调用方前置中间件。
// 适用于本地会话补齐凭据等自定义接入场景，仍强制要求显式能力绑定。
func (r *Routes) AuthorizedWith(beforeAuthorization ...gin.HandlerFunc) *RouteGroup {
	base := r.Authorized()
	if len(beforeAuthorization) == 0 {
		return base
	}
	assertHandlersNotNil("授权前置中间件", beforeAuthorization)
	chain := make([]gin.HandlerFunc, 0, len(r.identity)+len(beforeAuthorization)+len(r.authorize))
	chain = append(chain, r.identity...)
	chain = append(chain, beforeAuthorization...)
	chain = append(chain, r.authorize...)
	group := r.registry.Group("", chain...)
	group.requireBinding = true
	return group
}

// PublicRouteHandler 声明公开路由的处理器契约。
type PublicRouteHandler interface {
	PublicRoutes(server gin.IRouter)
}

// IdentityRouteHandler 声明仅登录路由的处理器契约。
type IdentityRouteHandler interface {
	IdentityRoutes(server *RouteGroup)
}

// ProtectedRouteHandler 声明受控路由的处理器契约（直接绑定 IRegistry）。
type ProtectedRouteHandler interface {
	PrivateRoutes(server *ProtectedGroup)
}

// MountHandlers 按 Public -> Identity -> Private 顺序自动分发并注册一组 Handler。
// Handler 只需按需实现对应接口，无需编写空方法，也无需在 ioc 中重复点名。
func (r *Routes) MountHandlers(handlers ...any) {
	for _, h := range handlers {
		if h == nil {
			panic("路由处理器不能为空")
		}
		matched := false
		if pub, ok := h.(PublicRouteHandler); ok {
			pub.PublicRoutes(r.Public())
			matched = true
		}
		if id, ok := h.(IdentityRouteHandler); ok {
			id.IdentityRoutes(r.Authenticated())
			matched = true
		}
		if priv, ok := h.(ProtectedRouteHandler); ok {
			reg, ok := h.(IRegistry)
			if !ok {
				panic(fmt.Sprintf("%T 实现了 ProtectedRouteHandler，但未嵌入或实现 capability.IRegistry", h))
			}
			priv.PrivateRoutes(r.Protected(reg))
			matched = true
		}
		if !matched {
			panic(fmt.Sprintf("%T 未实现任何路由注册接口 (PublicRoutes/IdentityRoutes/PrivateRoutes)", h))
		}
	}
}

// Group 绑定统一路径前缀，避免在同一模块内重复声明基础路径。
func (r *Routes) Group(relativePath string) *ScopedRoutes {
	return &ScopedRoutes{
		routes: r,
		prefix: relativePath,
	}
}

// Protected 返回绑定指定能力注册表的受控路由组，编译期强制要求声明能力码与名称。
func (r *Routes) Protected(reg IRegistry, relativePath ...string) *ProtectedGroup {
	prefix := ""
	if len(relativePath) > 0 {
		prefix = relativePath[0]
	}
	return newProtectedGroup(r.Authorized().Group(prefix), reg)
}

// ScopedRoutes 共享同一路径前缀的三层路由视图。
type ScopedRoutes struct {
	routes *Routes
	prefix string
}

// Public 返回当前前缀下的公开路由组。
func (s *ScopedRoutes) Public(middleware ...gin.HandlerFunc) *gin.RouterGroup {
	return s.routes.public.Group(s.prefix, middleware...)
}

// Authenticated 返回当前前缀下的仅登录路由组。
func (s *ScopedRoutes) Authenticated(middleware ...gin.HandlerFunc) *RouteGroup {
	return s.routes.Authenticated().Group(s.prefix, middleware...)
}

// Authorized 返回当前前缀下的受控路由组。
func (s *ScopedRoutes) Authorized(middleware ...gin.HandlerFunc) *RouteGroup {
	return s.routes.Authorized().Group(s.prefix, middleware...)
}

// Protected 返回当前前缀下绑定了能力注册表的受控路由组。
func (s *ScopedRoutes) Protected(reg IRegistry, middleware ...gin.HandlerFunc) *ProtectedGroup {
	return newProtectedGroup(s.routes.Authorized().Group(s.prefix, middleware...), reg)
}

// ProtectedGroup 将 IRegistry 与受控路由组绑定，消除手动拼接 .Define(...).Route() 的样板代码。
type ProtectedGroup struct {
	group *RouteGroup
	reg   IRegistry
}

func newProtectedGroup(group *RouteGroup, reg IRegistry) *ProtectedGroup {
	if reg == nil {
		panic("受控路由组需要绑定能力注册表")
	}
	return &ProtectedGroup{group: group, reg: reg}
}

// Group 派生带子路径前缀或中间件的受控路由组。
func (p *ProtectedGroup) Group(relativePath string, middleware ...gin.HandlerFunc) *ProtectedGroup {
	return &ProtectedGroup{
		group: p.group.Group(relativePath, middleware...),
		reg:   p.reg,
	}
}

// Sub 派生子模块能力命名空间，路由路径前缀保持不变。
func (p *ProtectedGroup) Sub(module string, group ...string) *ProtectedGroup {
	return &ProtectedGroup{
		group: p.group,
		reg:   p.reg.Sub(module, group...),
	}
}

// Module 派生子模块能力命名空间（Sub 的语义别名）。
func (p *ProtectedGroup) Module(module string, group ...string) *ProtectedGroup {
	return p.Sub(module, group...)
}

// For 切换至指定跨领域模型，路由路径前缀保持不变。
func (p *ProtectedGroup) For(m Model) *ProtectedGroup {
	return &ProtectedGroup{
		group: p.group,
		reg:   p.reg.For(m),
	}
}

func (p *ProtectedGroup) GET(relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	return p.Handle(http.MethodGet, relativePath, code, name, handler)
}

func (p *ProtectedGroup) POST(relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	return p.Handle(http.MethodPost, relativePath, code, name, handler)
}

func (p *ProtectedGroup) PUT(relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	return p.Handle(http.MethodPut, relativePath, code, name, handler)
}

func (p *ProtectedGroup) PATCH(relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	return p.Handle(http.MethodPatch, relativePath, code, name, handler)
}

func (p *ProtectedGroup) DELETE(relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	return p.Handle(http.MethodDelete, relativePath, code, name, handler)
}

// Handle 注册受控路由并强制绑定逻辑能力，返回可链式修饰的 RouteSpec。
func (p *ProtectedGroup) Handle(method, relativePath, code, name string, handler gin.HandlerFunc) *RouteSpec {
	if code == "" || name == "" {
		fullPath := joinRoutePath(p.group.group.BasePath(), relativePath)
		panic(fmt.Sprintf("%s %s 必须声明能力编码与名称", method, fullPath))
	}
	cap := p.reg.Define(name, code)
	rb := cap.Route()
	p.group.Handle(method, relativePath, handler, rb)
	fullPath := joinRoutePath(p.group.group.BasePath(), relativePath)
	return &RouteSpec{
		registry: p.group.registry,
		method:   method,
		fullPath: fullPath,
		cap:      cap,
		rb:       rb,
	}
}

// RouteSpec 允许在路由注册后链式补充能力元数据，并同步刷新路由注册表快照。
type RouteSpec struct {
	registry *RouteRegistry
	method   string
	fullPath string
	cap      *Capability
	rb       *RouteBinding
}

func (s *RouteSpec) sync() *RouteSpec {
	s.registry.setRouteInfo(s.method, s.fullPath, s.rb.resourceInfo())
	return s
}

func (s *RouteSpec) Group(group string) *RouteSpec {
	s.cap.Group(group)
	return s.sync()
}

func (s *RouteSpec) Needs(codes ...string) *RouteSpec {
	s.cap.Needs(codes...)
	return s.sync()
}

func (s *RouteSpec) NoSync() *RouteSpec {
	s.cap.NoSync()
	return s.sync()
}

func (s *RouteSpec) NoAudit() *RouteSpec {
	s.cap.NoAudit()
	s.rb.NoAudit()
	return s.sync()
}

func (s *RouteSpec) Scope(scope string) *RouteSpec {
	s.cap.Scope(scope)
	return s.sync()
}

func (s *RouteSpec) AllowCrossTenant() *RouteSpec {
	s.rb.AllowCrossTenant()
	return s.sync()
}

// TenantOverride 标记该路由允许系统管理员通过请求头覆写执行租户上下文。
func (s *RouteSpec) TenantOverride() *RouteSpec {
	s.rb.TenantOverride()
	return s.sync()
}

func (s *RouteSpec) AccessScope(profile pbac.FilterProfile, presets ...pbac.AccessScopePreset) *RouteSpec {
	s.cap.AccessScope(profile, presets...)
	s.rb.filterProfile = profile
	return s.sync()
}

func (s *RouteSpec) Name(apiName string) *RouteSpec {
	s.rb.Name(apiName)
	return s.sync()
}
