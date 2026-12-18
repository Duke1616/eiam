package permission

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/ecodeclub/ekit/slice"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
)

var (
	// actionPriorityRules 预编译动作优先级正则，提升排序性能
	actionPriorityRules = []struct {
		pattern *regexp.Regexp
		weight  int
	}{
		{pattern: regexp.MustCompile(`^(view|list|get|manifest|show).*`), weight: 100},
		{pattern: regexp.MustCompile(`^(add|create|save|new).*`), weight: 90},
		{pattern: regexp.MustCompile(`^(edit|update|modify|toggle|change).*`), weight: 80},
		{pattern: regexp.MustCompile(`^(delete|revoke|remove|drop).*`), weight: 70},
	}
)

func (s *permissionService) CreatePermission(ctx context.Context, p domain.Permission) (int64, error) {
	return s.permRepo.CreatePermission(ctx, p)
}

func (s *permissionService) GetByCode(ctx context.Context, code string) (domain.Permission, error) {
	return s.permRepo.GetByCode(ctx, code)
}

func (s *permissionService) GetPermissionManifest(ctx context.Context) (domain.PermissionManifest, error) {
	isSystem := ctxutil.GetTenantID(ctx).Int64() == ctxutil.SystemTenantID

	// 1. 优先尝试读取 Redis 集中缓存
	if cachedManifest, err := s.permRepo.GetManifest(ctx, isSystem); err == nil {
		return cachedManifest, nil
	}

	var (
		perms        []domain.Permission
		svcMetas     []domain.Service
		menuBindings map[string][]string
		eg           errgroup.Group
	)

	// 2. 并行抓取权限底数与服务元数据
	eg.Go(func() error {
		var err error
		perms, err = s.permRepo.ListAllPermissions(ctx)
		return err
	})
	eg.Go(func() error {
		var err error
		svcMetas, err = s.resourceSvc.ListServices(ctx)
		return err
	})
	eg.Go(func() error {
		var err error
		menuBindings, err = s.permRepo.GetMenuBindings(ctx)
		return err
	})

	if err := eg.Wait(); err != nil {
		return domain.PermissionManifest{}, err
	}

	// 3. 数据预处理
	perms = filterByScope(ctx, perms)
	for i := range perms {
		if urns, ok := menuBindings[perms[i].Code]; ok && len(urns) > 0 {
			perms[i].HasMenu = true
			perms[i].MenuURNs = urns
		}
	}
	svcMap := slice.ToMap(svcMetas, func(s domain.Service) string { return s.Code })

	// 4. 构建资产树
	serviceNodes := toServiceNodes(perms, svcMap)

	manifest := domain.PermissionManifest{
		Permissions: perms,
		Services:    serviceNodes,
	}

	// 5. 异步/同步回写 Redis 缓存
	_ = s.permRepo.SetManifest(ctx, isSystem, manifest)

	return manifest, nil
}

// filterByScope 租户隔离过滤
func filterByScope(ctx context.Context, perms []domain.Permission) []domain.Permission {
	if ctxutil.GetTenantID(ctx).Int64() == ctxutil.SystemTenantID {
		return perms
	}
	return lo.Filter(perms, func(p domain.Permission, _ int) bool {
		return p.Scope == domain.ScopeTenant
	})
}

// toServiceNodes 核心变换逻辑：按 Service -> Group 聚合
func toServiceNodes(perms []domain.Permission, svcMap map[string]domain.Service) []domain.ServiceNode {
	svcGroups := lo.GroupBy(perms, func(p domain.Permission) string { return p.Service })

	nodes := lo.MapToSlice(svcGroups, func(svcCode string, permsInSvc []domain.Permission) domain.ServiceNode {
		svcName := strings.ToUpper(svcCode)
		// 未在服务目录登记的服务统一归类为 external；已登记但未显式填分类的沿用 platform 默认值。
		category := domain.ServiceCategoryExternal
		if meta, ok := svcMap[svcCode]; ok {
			if meta.Name != "" {
				svcName = meta.Name
			}
			category = lo.CoalesceOrEmpty(meta.Category, domain.ServiceCategoryPlatform)
		}

		return domain.ServiceNode{
			Code:     svcCode,
			Name:     svcName,
			Category: category,
			Groups:   buildGroupNodes(permsInSvc),
		}
	})

	// 服务层级排序
	slices.SortFunc(nodes, func(a, b domain.ServiceNode) int {
		return strings.Compare(a.Code, b.Code)
	})
	return nodes
}

// buildGroupNodes 分组树形组装逻辑
func buildGroupNodes(perms []domain.Permission) []domain.GroupNode {
	root := newGroupTrie("")

	// 1. 构建 Code 到 Sort 的映射映射关系，用来作为 Group 的物理注入先后顺序权重
	codeToSortMap := make(map[string]int, len(perms))
	for _, p := range perms {
		codeToSortMap[p.Code] = p.Sort
	}

	// 2. 将数据插入字典树
	for _, p := range perms {
		parts := strings.Split(p.Group, "/")
		root.insert(parts, p.Code)
	}

	return root.toGroupNodes(sortActions, codeToSortMap)
}

// groupTrie 权限分组辅助字典树
type groupTrie struct {
	name     string
	actions  []string
	children map[string]*groupTrie
}

func newGroupTrie(name string) *groupTrie {
	return &groupTrie{
		name:     name,
		children: make(map[string]*groupTrie),
	}
}

func (t *groupTrie) insert(path []string, action string) {
	curr := t
	for _, part := range path {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, exists := curr.children[part]; !exists {
			curr.children[part] = newGroupTrie(part)
		}
		curr = curr.children[part]
	}
	curr.actions = append(curr.actions, action)
}

// getMinSort 递归获取该分支下所有 Action 权限点的最小 Sort
func (t *groupTrie) getMinSort(codeToSortMap map[string]int) int {
	minSort := 999999 // 默认一个极大值

	for _, act := range t.actions {
		if sortVal, ok := codeToSortMap[act]; ok && sortVal < minSort {
			minSort = sortVal
		}
	}

	for _, child := range t.children {
		childMinSort := child.getMinSort(codeToSortMap)
		if childMinSort < minSort {
			minSort = childMinSort
		}
	}

	return minSort
}

func (t *groupTrie) toGroupNodes(sortActions func([]string), codeToSortMap map[string]int) []domain.GroupNode {
	if len(t.children) == 0 {
		return nil
	}

	// 引入包含物理权重的节点结构
	type nodeWeight struct {
		node    domain.GroupNode
		minSort int
	}

	weights := make([]nodeWeight, 0, len(t.children))
	for _, child := range t.children {
		sortActions(child.actions)

		weights = append(weights, nodeWeight{
			node: domain.GroupNode{
				Name:     child.name,
				Actions:  child.actions,
				Children: child.toGroupNodes(sortActions, codeToSortMap),
			},
			minSort: child.getMinSort(codeToSortMap),
		})
	}

	// 优先按物理注册顺序的最小 Sort 排序，相同退化为字母序
	slices.SortFunc(weights, func(a, b nodeWeight) int {
		if a.minSort != b.minSort {
			return a.minSort - b.minSort
		}
		return strings.Compare(a.node.Name, b.node.Name)
	})

	// 还原转换结果
	nodes := make([]domain.GroupNode, len(weights))
	for i, w := range weights {
		nodes[i] = w.node
	}

	return nodes
}

// sortActions 动作权重排序算法 (支持正则匹配)
func sortActions(actions []string) {
	// 定义正则优先级规则 (按顺序匹配，命中即止)
	type rule struct {
		pattern *regexp.Regexp
		weight  int
	}

	rules := []rule{
		{pattern: regexp.MustCompile(`^(view|list|get|manifest|show).*`), weight: 100},
		{pattern: regexp.MustCompile(`^(add|create|save|new).*`), weight: 90},
		{pattern: regexp.MustCompile(`^(edit|update|modify|toggle|change).*`), weight: 80},
		{pattern: regexp.MustCompile(`^(delete|revoke|remove|drop).*`), weight: 70},
	}

	priority := func(code string) int {
		parts := strings.Split(code, ":")
		action := parts[len(parts)-1]

		for _, r := range rules {
			if r.pattern.MatchString(action) {
				return r.weight
			}
		}
		return 0
	}

	slices.SortFunc(actions, func(a, b string) int {
		pa, pb := priority(a), priority(b)
		if pa != pb {
			return pb - pa
		}
		return strings.Compare(a, b)
	})
}

func (s *permissionService) BindResourcesToPermission(ctx context.Context, permId int64, permCode string, resURNs []string) error {
	sysCtx := ctxutil.WithTenantID(ctx, ctxutil.SystemTenantID)
	return s.permRepo.BindResources(sysCtx, permId, permCode, resURNs)
}
