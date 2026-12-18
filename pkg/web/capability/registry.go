package capability

import (
	"strings"
	"sync"

	"github.com/samber/lo"
)

// IRegistry 是 capability 权限注册表的统一契约
type IRegistry interface {
	PermissionProvider

	// Define 声明一个业务逻辑能力包 (推荐的纯正新设计：Define + Bind)
	Define(name, code string) *Capability

	// For 切换至指定业务领域 (自动注入 Model 的 Service, Name, Group)，用于优雅跨领域挂载能力
	For(m Model) IRegistry

	// Module 派生子模块命名空间 (彻底解决同一个 Handler 内多子业务 Code 冲突)
	Module(module string, group ...string) IRegistry

	// Sub 等同于 Module (语义别名)
	Sub(module string, group ...string) IRegistry

	// DefaultScope 设置当前注册表默认作用域
	DefaultScope(scope string) IRegistry

	// GetPermission 根据 code 精确检索权限元数据
	GetPermission(code string) (Permission, bool)
}

type permStore struct {
	mu       sync.RWMutex
	data     map[string]*Permission
	nextSort int
}

func newPermStore() *permStore {
	return &permStore{data: make(map[string]*Permission)}
}

func (s *permStore) allocSort() int {
	s.nextSort++
	return s.nextSort
}

type registry struct {
	service      string
	module       string
	group        string
	defaultScope string
	store        *permStore
	sort         int
}

// NewRegistry 初始化一个业务模块权限注册表
func NewRegistry(service, module, group string) IRegistry {
	return &registry{
		service:      service,
		module:       module,
		group:        group,
		defaultScope: ScopeTenant,
		store:        newPermStore(),
	}
}

func (r *registry) ProvidePermissions() []Permission {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	return lo.Map(lo.Values(r.store.data), func(p *Permission, _ int) Permission {
		return *p
	})
}

func (r *registry) GetPermission(code string) (Permission, bool) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	p, ok := r.store.data[code]
	if !ok || p == nil {
		return Permission{}, false
	}
	return *p, true
}

func (r *registry) DefaultScope(scope string) IRegistry {
	r.defaultScope = scope
	return r
}

// Module 派生子模块命名空间（如在 codebook 下派生 "version" 或 "project"）
func (r *registry) Module(module string, group ...string) IRegistry {
	g := r.group
	if len(group) > 0 && group[0] != "" {
		g = group[0]
	}
	sub := &registry{
		service:      r.service,
		module:       module,
		group:        g,
		defaultScope: r.defaultScope,
		store:        r.store, // 共享底层存储
	}
	return sub
}

func (r *registry) For(m Model) IRegistry {
	svc := r.service
	if m.Service != "" {
		svc = m.Service
	}
	scope := r.defaultScope
	if m.Scope != "" {
		scope = m.Scope
	}
	sub := &registry{
		service:      svc,
		module:       m.Name,
		group:        m.Group,
		defaultScope: scope,
		store:        r.store, // 共享底层存储与数据上报
	}
	return sub
}

// Sub 派生领域内子命名空间 (自动建立 group 的树状层级递进)
func (r *registry) Sub(name string, title ...string) IRegistry {
	subModule := name
	if subModule == "" {
		subModule = r.module
	}

	groupTitle := r.group
	if len(title) > 0 && title[0] != "" {
		groupTitle = joinGroup(r.group, title[0])
	}

	sub := &registry{
		service:      r.service,
		module:       subModule,
		group:        groupTitle,
		defaultScope: r.defaultScope,
		store:        r.store,
	}
	return sub
}

func joinGroup(parent, child string) string {
	if parent == "" {
		return child
	}
	if child == "" {
		return parent
	}
	if strings.HasPrefix(child, parent+"/") {
		return child
	}
	return parent + "/" + child
}

// 在补全命名空间前拒绝空编码，避免空值被转换为合法前缀。
func (r *registry) Define(name, code string) *Capability {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(code) == "" {
		panic("必须声明能力编码与名称")
	}
	fullCode := r.normalizeCode(code)

	r.store.mu.Lock()
	existing, ok := r.store.data[fullCode]
	if !ok {
		sortVal := r.sort
		if sortVal == 0 {
			sortVal = r.store.allocSort()
			r.sort = sortVal
		}
		existing = &Permission{
			Service: r.service,
			Code:    fullCode,
			Name:    name,
			Group:   r.group,
			Scope:   r.defaultScope,
			Sort:    sortVal,
		}
		r.store.data[fullCode] = existing
	}
	r.store.mu.Unlock()

	return newCapability(r, existing)
}

func (r *registry) normalizeCode(code string) string {
	servicePrefix := r.service + ":"
	if strings.HasPrefix(code, servicePrefix) {
		return code
	}
	if strings.Contains(code, ":") {
		return servicePrefix + code
	}
	if r.module != "" {
		return servicePrefix + r.module + ":" + code
	}
	return servicePrefix + code
}
