package permission

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Duke1616/eiam/internal/authz"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/ecodeclub/ekit/set"
	"github.com/ecodeclub/ekit/slice"
	"github.com/samber/lo"
)

// CheckAPIDecision 对接口执行授权，并返回与已登记 API profile 绑定的结构化决策。
func (s *permissionService) CheckAPIDecision(ctx context.Context, username, serviceName, method, path string) (pbac.Decision, error) {
	evaluation := defaultEvaluationContext(username)
	// 1. 资产发现
	api, err := s.resourceSvc.FindAPIByPath(ctx, serviceName, method, path)
	if err != nil {
		return pbac.Decision{}, fmt.Errorf("查询接口资产失败: %w", err)
	}
	if api.ID == 0 {
		// Fail-closed: 未注册资产直接拒绝，不暴露资产缺失细节
		return pbac.Decision{}, nil
	}

	// 2. 映射发现 (找到该接口绑定的逻辑权限码)
	urn := api.URN()
	targetCodes, err := s.permRepo.FindCodesByResource(ctx, urn)
	if err != nil {
		return pbac.Decision{}, fmt.Errorf("查询接口映射错误: %w", err)
	}

	// 受控路由缺少绑定时拒绝，避免资产同步故障扩大访问权限。
	if len(targetCodes) == 0 {
		return pbac.Decision{ReasonCode: pbac.ReasonAssetUnbound, Reason: "接口未绑定权限码"}, nil
	}

	// 4. 边界拦截：普通租户严禁访问系统级权限点
	if err = s.boundary.ValidateActionScopes(ctx, targetCodes); err != nil {
		return pbac.Decision{}, err
	}

	// 5. 权限依赖展开 (核心逻辑：检查父节点)
	// 从仓储层反向查找哪些权限码依赖了当前接口要求的 targetCodes（底层包含 Redis 缓存拦截）
	candidateActions, err := s.expandParentActions(ctx, targetCodes)
	if err != nil {
		return pbac.Decision{}, err
	}

	// 6. 业务鉴权：执行精准的 OPA 策略判定
	policies, err := s.getEffectivePolicies(ctx, username)
	if err != nil {
		return pbac.Decision{}, err
	}

	decision, err := s.authorizer.Decide(ctx, authz.AuthInput{
		Actions:       candidateActions,
		Resource:      urn,
		Policies:      policies,
		Attributes:    evaluation.Attributes(),
		FilterProfile: api.FilterProfile,
	})
	if err != nil {
		return pbac.Decision{}, err
	}
	decision.FilterProfile = api.FilterProfile
	return decision, nil
}

// expandParentActions 通过仓储层反向查询，将目标权限码展开为其所有的“上级权限码”（底层包含 Redis 二级缓存）
func (s *permissionService) expandParentActions(ctx context.Context, targetCodes []string) ([]string, error) {
	// 1. 获取依赖于 targetCodes 的父级权限码
	parents, err := s.permRepo.FindParentsByNeeds(ctx, targetCodes)
	if err != nil {
		return nil, err
	}

	// 2. 合并并去重
	actionSet := set.NewMapSet[string](len(targetCodes) + len(parents))
	for _, code := range targetCodes {
		actionSet.Add(code)
	}
	for _, p := range parents {
		actionSet.Add(p)
	}

	return actionSet.Keys(), nil
}

// CheckPermission 针对特定 URN 的直接 Action 匹配
func (s *permissionService) CheckPermission(ctx context.Context, username string, action, resourceURN string) (bool, error) {
	policies, err := s.getEffectivePolicies(ctx, username)
	if err != nil {
		return false, err
	}

	return s.authorizer.Authorize(ctx, authz.AuthInput{
		Actions:    []string{action},
		Resource:   resourceURN,
		Policies:   policies,
		Attributes: defaultEvaluationContext(username).Attributes(),
	})
}

func defaultEvaluationContext(username string) pbac.EvaluationContext {
	var evaluation pbac.EvaluationContext
	evaluation.Principal.Username = username
	evaluation.Environment.CurrentTime = time.Now()
	return evaluation
}

// GetAuthorizedCodes 获取用户拥有的所有逻辑权限代码 (走 OPA 批量裁决)
func (s *permissionService) GetAuthorizedCodes(ctx context.Context, username string) ([]string, error) {
	// 1. 获取全量可见清单 (已处理租户边界)
	manifest, err := s.GetPermissionManifest(ctx)
	if err != nil {
		return nil, err
	}

	// 2. 准备判定参数
	allCodes := lo.Map(manifest.Permissions, func(p domain.Permission, _ int) string {
		return p.Code
	})

	// 3. 获取用户策略
	policies, err := s.getEffectivePolicies(ctx, username)
	if err != nil {
		return nil, err
	}

	// 4. 执行 OPA 批量裁决
	// 策略：我们将每一个权限码（Code）伪装成一个资源（Resource）进行判定
	// OPA 的 AuthorizeBatch 会返回所有“允许访问”的资源名，这些资源名刚好就是我们要的权限码
	resourceActions := make(map[string][]string, len(allCodes))
	for _, code := range allCodes {
		resourceActions[code] = []string{code}
	}

	return s.authorizer.AuthorizeBatch(ctx, authz.AuthInput{
		BatchResources:  allCodes,
		ResourceActions: resourceActions,
		Policies:        policies,
		Attributes:      defaultEvaluationContext(username).Attributes(),
	})
}

// getEffectivePolicies 获取用户在当前上下文中所有有效的 Policy 对象 (含直接绑定、角色继承、系统角色收益)
func (s *permissionService) getEffectivePolicies(ctx context.Context, username string) ([]domain.Policy, error) {
	// 【核心优化】：身份对齐
	// 权限判定应当基于用户的“原始身份租户 (Origin)”而非“操作目标租户 (Target)”
	authTid := ctxutil.GetOriginTenantID(ctx)
	if authTid != 0 {
		ctx = ctxutil.WithTenantID(ctx, authTid.Int64())
	}

	// 1. 获取用户的所有角色和组（包括继承）
	roleSubjects, err := s.GetRolesForUser(ctx, username)
	if err != nil {
		return nil, err
	}

	// 2. 解析为合法的 Subject 列表 (过滤掉未知类型)
	parsedSubjects := lo.FilterMap(roleSubjects, func(rawSub string, _ int) (domain.Subject, bool) {
		sub := domain.ParseSubject(rawSub)
		return sub, sub.Type != "unknown"
	})

	// 3. 构造需要拉取绑定策略的主体集合 (用户 + 关联的角色与用户组)
	subjects := append([]domain.Subject{{Type: domain.SubjectTypeUser, ID: username}}, parsedSubjects...)

	// 4. 仅提取出角色代码集合 (用于查询内联策略)
	roleCodes := lo.FilterMap(parsedSubjects, func(sub domain.Subject, _ int) (string, bool) {
		return sub.ID, sub.Type == domain.SubjectTypeRole
	})

	// 5. 获取所有主体的策略
	policiesMap, err := s.policySvc.GetAttachedBySubjects(ctx, subjects)
	if err != nil {
		return nil, err
	}

	// 6. 获取角色的内联策略
	roles, err := s.roleSvc.ListByIncludeCodes(ctx, roleCodes)
	if err != nil {
		return nil, err
	}

	return mergePolicies(policiesMap, roles), nil
}

// 只有持久化托管策略具有稳定身份。不同角色的内联策略可以同名，丢弃任意一份都可能改变显式拒绝的结果。
func mergePolicies(attached map[string][]domain.Policy, roles []domain.Role) []domain.Policy {
	type identity struct{ tenantID, id int64 }
	seen := make(map[identity]struct{})
	var policies []domain.Policy
	for _, key := range slices.Sorted(maps.Keys(attached)) {
		for _, p := range attached[key] {
			if p.ID > 0 {
				k := identity{p.TenantID, p.ID}
				if _, ok := seen[k]; ok {
					continue
				}
				seen[k] = struct{}{}
			}
			policies = append(policies, p)
		}
	}
	for _, role := range roles {
		policies = append(policies, role.InlinePolicies...)
	}
	return policies
}

// GetAuthorizedMenus 过滤授权菜单并构建层级树
func (s *permissionService) GetAuthorizedMenus(ctx context.Context, username string) (domain.MenuTree, error) {
	return s.GetAuthorizedMenusByPlatform(ctx, username, "")
}

// GetAuthorizedMenusByPlatform 按指定平台过滤授权菜单并构建层级树，避免无关菜单进入 OPA 计算
func (s *permissionService) GetAuthorizedMenusByPlatform(ctx context.Context, username, platform string) (domain.MenuTree, error) {
	// 1. 拉取元数据全集体
	allMenus, err := s.resourceSvc.ListAllMenus(ctx)
	if err != nil || len(allMenus) == 0 {
		return domain.MenuTree{}, err
	}

	// 若指定了平台过滤，在进入 OPA 批量裁决前先裁剪菜单范围（含祖先节点）以降低开销
	if platform = strings.TrimSpace(platform); platform != "" {
		allMenus = filterMenusByPlatform(allMenus, platform)
		if len(allMenus) == 0 {
			return domain.MenuTree{}, nil
		}
	}

	// 2. 获取权限底数与策略池
	menuURNs := slice.Map(allMenus, func(_ int, m domain.Menu) string { return m.URN() })
	codesMap, err := s.permRepo.FindCodesByResourceURNs(ctx, menuURNs)
	if err != nil {
		return nil, err
	}

	// 3. 边界预过滤：非系统租户剔除掉所有包含 ScopeSystem 权限的菜单 URN
	if menuURNs, err = s.filterByBoundary(ctx, menuURNs, codesMap); err != nil {
		return nil, err
	}

	policies, err := s.getEffectivePolicies(ctx, username)
	if err != nil {
		return nil, err
	}

	// 4. 执行 OPA 批量裁决 (性能优化：全量菜单一次性判定)
	allowedURNs, err := s.authorizer.AuthorizeBatch(ctx, authz.AuthInput{
		BatchResources:  menuURNs,
		ResourceActions: buildResourceActionMap(menuURNs, codesMap),
		Policies:        policies,
		Attributes:      defaultEvaluationContext(username).Attributes(),
	})
	if err != nil {
		return nil, err
	}

	// 5. 执行可见性过滤与拓扑恢复
	filtered := filterAccessibleMenus(allMenus, codesMap, allowedURNs)
	return domain.MenuList(filtered).ToTree(), nil
}

// filterMenusByPlatform 按目标平台筛选菜单并保留其祖先路径以维持树形结构完整
func filterMenusByPlatform(all []domain.Menu, platform string) []domain.Menu {
	idMap := slice.ToMap(all, func(m domain.Menu) int64 { return m.ID })
	keep := set.NewMapSet[int64](len(all))

	for _, m := range all {
		if slices.Contains(m.Meta.Platforms, platform) {
			for id := m.ID; id != 0 && !keep.Exist(id); id = idMap[id].ParentID {
				keep.Add(id)
			}
		}
	}

	return lo.Filter(all, func(m domain.Menu, _ int) bool {
		return keep.Exist(m.ID)
	})
}

// filterByBoundary 根据系统边界定义，剔除当前租户无权查看的 URN 列表
func (s *permissionService) filterByBoundary(ctx context.Context, urns []string, codesMap map[string][]string) ([]string, error) {
	if ctxutil.GetTenantID(ctx).Int64() == ctxutil.SystemTenantID || len(urns) == 0 {
		return urns, nil
	}

	// 1. 批量识别哪些动作代码属于“系统级受限”
	allCodes := lo.Uniq(lo.Flatten(lo.Values(codesMap)))
	forbidden, err := s.boundary.GetForbiddenActions(ctx, allCodes)
	if err != nil || len(forbidden) == 0 {
		return urns, err
	}

	// 2. 内存级快速过滤
	forbiddenSet := set.NewMapSet[string](len(forbidden))
	for _, fc := range forbidden {
		forbiddenSet.Add(fc)
	}

	return lo.Filter(urns, func(u string, _ int) bool {
		return !slice.ContainsFunc(codesMap[u], forbiddenSet.Exist)
	}), nil
}

// buildResourceActionMap 构建 URN -> 动作候选集的映射表
func buildResourceActionMap(urns []string, codesMap map[string][]string) map[string][]string {
	resActions := make(map[string][]string, len(urns))
	for _, u := range urns {
		actions := []string{"*"}
		if codes, ok := codesMap[u]; ok {
			actions = append(actions, codes...)
		}
		resActions[u] = actions
	}
	return resActions
}

// filterAccessibleMenus 根据 OPA 允许列表及公共资产定义，筛选最终可见节点
func filterAccessibleMenus(all []domain.Menu, codesMap map[string][]string, allowedURNs []string) []domain.Menu {
	// 1. 预处理数据
	allowedSet := set.NewMapSet[string](len(allowedURNs))
	for _, u := range allowedURNs {
		allowedSet.Add(u)
	}
	idMap := slice.ToMap(all, func(m domain.Menu) int64 { return m.ID })

	// 统计是否有子节点，用于判定公共叶子
	hasChildren := make(map[int64]bool, len(all))
	for _, m := range all {
		if m.ParentID != 0 {
			hasChildren[m.ParentID] = true
		}
	}

	// 2. 使用 Set 记录可见 ID，并执行回溯
	visible := set.NewMapSet[int64](len(all))
	for _, m := range all {
		u := m.URN()
		_, isBound := codesMap[u]
		if allowedSet.Exist(u) || (!isBound && !hasChildren[m.ID]) {
			for id := m.ID; id != 0 && !visible.Exist(id); id = idMap[id].ParentID {
				visible.Add(id)
			}
		}
	}

	// 3. 收集结果
	return slice.Map(visible.Keys(), func(_ int, id int64) domain.Menu {
		return idMap[id]
	})
}

func (s *permissionService) GetMenusByURNs(ctx context.Context, urns []string) ([]domain.Menu, error) {
	if len(urns) == 0 {
		return nil, nil
	}

	allMenus, err := s.resourceSvc.ListAllMenus(ctx)
	if err != nil {
		return nil, err
	}

	urnSet := lo.SliceToMap(urns, func(u string) (string, struct{}) {
		return u, struct{}{}
	})

	return lo.Filter(allMenus, func(m domain.Menu, _ int) bool {
		_, ok := urnSet[m.URN()]
		return ok
	}), nil
}
