package capability

import (
	"fmt"
	"net/http"
	"reflect"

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

// Routes 为业务模块提供统一的 Public / Identity / Private 三层路由入口。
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
func (r *Routes) Identity() *RouteGroup {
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

// PrivateRouteHandler 声明受控路由的处理器契约（直接绑定 IRegistry）。
type PrivateRouteHandler interface {
	IRegistry
	PrivateRoutes(server *PrivateGroup)
}

// MountHandlers 按 Public -> Identity -> Private 顺序自动分发并注册一组 Handler。
// Handler 只需按需实现对应接口，无需编写空方法，也无需在 ioc 中重复点名。
func (r *Routes) MountHandlers(handlers ...any) {
	for _, h := range handlers {
		if isNilHandler(h) {
			panic(fmt.Sprintf("%T 路由处理器为 nil（未装配），请检查依赖注入或条件挂载分支", h))
		}
		matched := false
		if pub, ok := h.(PublicRouteHandler); ok {
			pub.PublicRoutes(r.Public())
			matched = true
		}
		if id, ok := h.(IdentityRouteHandler); ok {
			id.IdentityRoutes(r.Identity())
			matched = true
		}
		if priv, ok := h.(PrivateRouteHandler); ok {
			priv.PrivateRoutes(r.Private(priv))
			matched = true
		}
		if !matched {
			panic(fmt.Sprintf("%T 未实现任何路由注册接口 (PublicRoutes/IdentityRoutes/PrivateRoutes)", h))
		}
	}
}

// isNilHandler 识别类型化 nil：接口里的 nil 指针与 nil 不相等，放过去只会在方法体内炸成
// 运行期方法调用错误，丢失"哪个处理器没装配"这条定位信息。
func isNilHandler(h any) bool {
	if h == nil {
		return true
	}
	v := reflect.ValueOf(h)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// Group 绑定统一路径前缀，避免在同一模块内重复声明基础路径。
func (r *Routes) Group(relativePath string) *ScopedRoutes {
	return &ScopedRoutes{
		routes: r,
		prefix: relativePath,
	}
}

// Private 返回绑定指定能力注册表的受控路由组，编译期强制要求声明能力码与名称。
func (r *Routes) Private(reg IRegistry, relativePath ...string) *PrivateGroup {
	prefix := ""
	if len(relativePath) > 0 {
		prefix = relativePath[0]
	}
	return newPrivateGroup(r.Authorized().Group(prefix), reg)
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

// Identity 返回当前前缀下的仅登录路由组。
func (s *ScopedRoutes) Identity(middleware ...gin.HandlerFunc) *RouteGroup {
	return s.routes.Identity().Group(s.prefix, middleware...)
}

// Authorized 返回当前前缀下的受控路由组。
func (s *ScopedRoutes) Authorized(middleware ...gin.HandlerFunc) *RouteGroup {
	return s.routes.Authorized().Group(s.prefix, middleware...)
}

// Private 返回当前前缀下绑定了能力注册表的受控路由组。
func (s *ScopedRoutes) Private(reg IRegistry, middleware ...gin.HandlerFunc) *PrivateGroup {
	return newPrivateGroup(s.routes.Authorized().Group(s.prefix, middleware...), reg)
}

// PrivateGroup 将 IRegistry 与受控路由组绑定，消除手动拼接 .Define(...).Route() 的样板代码。
type PrivateGroup struct {
	group *RouteGroup
	reg   IRegistry
}

func newPrivateGroup(group *RouteGroup, reg IRegistry) *PrivateGroup {
	if reg == nil {
		panic("受控路由组需要绑定能力注册表")
	}
	return &PrivateGroup{group: group, reg: reg}
}

// Group 派生带子路径前缀或中间件的受控路由组。
func (p *PrivateGroup) Group(relativePath string, middleware ...gin.HandlerFunc) *PrivateGroup {
	return &PrivateGroup{
		group: p.group.Group(relativePath, middleware...),
		reg:   p.reg,
	}
}

// Sub 派生子模块能力命名空间，路由路径前缀保持不变。
func (p *PrivateGroup) Sub(module string, group ...string) *PrivateGroup {
	return &PrivateGroup{
		group: p.group,
		reg:   p.reg.Sub(module, group...),
	}
}

// Module 派生子模块能力命名空间（Sub 的语义别名）。
func (p *PrivateGroup) Module(module string, group ...string) *PrivateGroup {
	return p.Sub(module, group...)
}

// For 切换至指定跨领域模型，路由路径前缀保持不变。
func (p *PrivateGroup) For(m Model) *PrivateGroup {
	return &PrivateGroup{
		group: p.group,
		reg:   p.reg.For(m),
	}
}

func (p *PrivateGroup) Define(name, code string) *Capability {
	return p.reg.Define(name, code)
}

func (p *PrivateGroup) GET(path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	p.Handle(http.MethodGet, path, ability, handler, opts...)
}

func (p *PrivateGroup) POST(path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	p.Handle(http.MethodPost, path, ability, handler, opts...)
}

func (p *PrivateGroup) PUT(path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	p.Handle(http.MethodPut, path, ability, handler, opts...)
}

func (p *PrivateGroup) PATCH(path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	p.Handle(http.MethodPatch, path, ability, handler, opts...)
}

func (p *PrivateGroup) DELETE(path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	p.Handle(http.MethodDelete, path, ability, handler, opts...)
}

// Handle 每次创建独立绑定，避免路由级租户覆写和审计选项影响共享能力的其他接口。
func (p *PrivateGroup) Handle(method, path string, ability *Capability, handler gin.HandlerFunc, opts ...RouteOption) {
	if ability == nil || ability.reg == nil || ability.perm == nil {
		panic(fmt.Sprintf("%s %s 缺少有效能力", method, joinRoutePath(p.group.group.BasePath(), path)))
	}
	if _, ok := p.reg.GetPermission(ability.Code()); !ok {
		panic(fmt.Sprintf("%s %s 使用了未注册的能力 %s", method, path, ability.Code()))
	}
	p.group.Handle(method, path, handler, ability.Route(opts...))
}
