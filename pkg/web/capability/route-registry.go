package capability

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"
)

type routeKey struct {
	method string
	path   string
}

// RouteRegistry 绑定单个 Gin engine。应在启动期注册并封存，再开始处理请求和同步资产。
type RouteRegistry struct {
	engine    *gin.Engine
	routes    map[routeKey]ResourceInfo
	providers []PermissionProvider
	providerSet map[PermissionProvider]struct{}
	sealed    bool
}

func NewRouteRegistry(engine *gin.Engine) *RouteRegistry {
	if engine == nil {
		panic("能力路由注册表需要 Gin engine")
	}
	return &RouteRegistry{
		engine:      engine,
		routes:      make(map[routeKey]ResourceInfo),
		providerSet: make(map[PermissionProvider]struct{}),
	}
}

func (r *RouteRegistry) trackProvider(p PermissionProvider) {
	if p == nil {
		return
	}
	if _, exists := r.providerSet[p]; exists {
		return
	}
	r.providerSet[p] = struct{}{}
	r.providers = append(r.providers, p)
}

// ProvidePermissions 汇总当前路由注册表关联的所有逻辑权限声明。
func (r *RouteRegistry) ProvidePermissions() []Permission {
	var perms []Permission
	for _, p := range r.providers {
		perms = append(perms, p.ProvidePermissions()...)
	}
	return perms
}

func (r *RouteRegistry) Group(relativePath string, middleware ...gin.HandlerFunc) *RouteGroup {
	return &RouteGroup{registry: r, group: r.engine.Group(relativePath, middleware...)}
}

// Seal 在开始服务前核对注册表与 Gin 使用的路由模板，并禁止后续写入。
func (r *RouteRegistry) Seal() {
	matched := 0
	for _, route := range r.engine.Routes() {
		if _, ok := r.routes[routeKey{method: route.Method, path: route.Path}]; ok {
			matched++
		}
	}
	if matched != len(r.routes) {
		panic("能力路由注册表与 Gin 路由不一致")
	}
	r.sealed = true
}

// Lookup 返回路由元数据。调用方应将返回的元数据视为只读。
func (r *RouteRegistry) Lookup(method, fullPath string) (ResourceInfo, bool) {
	info, ok := r.routes[routeKey{method: method, path: fullPath}]
	return info, ok
}

// LookupRequest 使用 Gin 匹配后的模板，避免将路径参数值作为权限键。
func (r *RouteRegistry) LookupRequest(ctx *gin.Context) (ResourceInfo, bool) {
	if !r.sealed {
		return ResourceInfo{}, false
	}
	return r.Lookup(ctx.Request.Method, ctx.FullPath())
}

// RouteGroup 注册普通路由或带能力绑定的路由。
type RouteGroup struct {
	registry       *RouteRegistry
	group          *gin.RouterGroup
	requireBinding bool
}

func (g *RouteGroup) Group(relativePath string, middleware ...gin.HandlerFunc) *RouteGroup {
	return &RouteGroup{
		registry:       g.registry,
		group:          g.group.Group(relativePath, middleware...),
		requireBinding: g.requireBinding,
	}
}

func (g *RouteGroup) GET(relativePath string, handler gin.HandlerFunc, binding ...*RouteBinding) {
	g.Handle(http.MethodGet, relativePath, handler, binding...)
}

func (g *RouteGroup) POST(relativePath string, handler gin.HandlerFunc, binding ...*RouteBinding) {
	g.Handle(http.MethodPost, relativePath, handler, binding...)
}

func (g *RouteGroup) PUT(relativePath string, handler gin.HandlerFunc, binding ...*RouteBinding) {
	g.Handle(http.MethodPut, relativePath, handler, binding...)
}

func (g *RouteGroup) PATCH(relativePath string, handler gin.HandlerFunc, binding ...*RouteBinding) {
	g.Handle(http.MethodPatch, relativePath, handler, binding...)
}

func (g *RouteGroup) DELETE(relativePath string, handler gin.HandlerFunc, binding ...*RouteBinding) {
	g.Handle(http.MethodDelete, relativePath, handler, binding...)
}

func (g *RouteGroup) Handle(method, relativePath string, handler gin.HandlerFunc, bindings ...*RouteBinding) {
	if g.registry.sealed {
		panic("能力路由注册表已封存")
	}

	fullPath := joinRoutePath(g.group.BasePath(), relativePath)
	if handler == nil {
		panic(fmt.Sprintf("%s %s 缺少路由处理器", method, fullPath))
	}

	if len(bindings) == 0 && !g.requireBinding {
		g.group.Handle(method, relativePath, handler)
		return
	}
	if len(bindings) != 1 || bindings[0] == nil || bindings[0].cap == nil {
		panic(fmt.Sprintf("%s %s 必须声明恰好一个有效的能力绑定", method, fullPath))
	}

	info := bindings[0].resourceInfo()
	if info.Code == "" || info.Service == "" {
		panic(fmt.Sprintf("%s %s 的能力绑定缺少能力码或服务名", method, fullPath))
	}

	g.group.Handle(method, relativePath, handler)
	if bindings[0].cap.reg != nil {
		g.registry.trackProvider(bindings[0].cap.reg)
	}
	info.Method = method
	info.Path = fullPath
	g.registry.setRouteInfo(method, fullPath, info)
}

func (r *RouteRegistry) setRouteInfo(method, fullPath string, info ResourceInfo) {
	if r.sealed {
		panic("能力路由注册表已封存")
	}
	info.Method = method
	info.Path = fullPath
	r.routes[routeKey{method: method, path: fullPath}] = info
}

// 与 Gin 保持一致，确保请求匹配和元数据注册使用同一个路由模板。
func joinRoutePath(basePath, relativePath string) string {
	if relativePath == "" {
		return basePath
	}
	fullPath := path.Join(basePath, relativePath)
	if strings.HasSuffix(relativePath, "/") && !strings.HasSuffix(fullPath, "/") {
		return fullPath + "/"
	}
	return fullPath
}
