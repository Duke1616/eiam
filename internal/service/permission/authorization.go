package permission

import (
	"context"
	"fmt"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/pkg/searcher"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/ecodeclub/ekit/slice"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
)

func (s *permissionService) SearchSubjects(ctx context.Context, keyword string, subType string, offset, limit int64) ([]domain.Subject, int64, error) {
	// 委托给注册中心处理路由与聚合
	p := s.registry.Route(subType)

	var (
		total    int64
		subjects []searcher.Subject
		eg       errgroup.Group
	)

	// 并行执行计数与搜索，两者互不依赖
	eg.Go(func() error {
		var err error
		total, err = p.CountSubjects(ctx, keyword)
		return err
	})
	eg.Go(func() error {
		var err error
		subjects, err = p.SearchSubjects(ctx, keyword, offset, limit)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nil, 0, err
	}

	return slice.Map(subjects, func(idx int, src searcher.Subject) domain.Subject {
		return domain.Subject{Type: src.Type, ID: src.ID, Name: src.Name, Desc: src.Desc}
	}), total, nil
}

func (s *permissionService) ListAuthorizations(ctx context.Context, query domain.AuthorizationQuery) ([]domain.Authorization, int64, error) {
	query.Offset = max(0, query.Offset)
	if query.Limit <= 0 {
		query.Limit = 10
	}
	switch query.ObjType {
	case domain.AuthObjRole:
		return s.listRoleAuthorizations(ctx, query)
	case domain.AuthObjSystemPolicy, domain.AuthObjCustomPolicy:
		return s.listPolicyAuthorizations(ctx, query)
	case "":
		// 按角色、策略顺序共用一个分页窗口，角色占满时仍需统计策略总数。
		roles, roleCount, err := s.listRoleAuthorizations(ctx, query)
		if err != nil {
			return nil, 0, fmt.Errorf("查询角色授权: %w", err)
		}
		query.Offset = max(0, query.Offset-roleCount)
		query.Limit -= int64(len(roles))
		policies, policyCount, err := s.listPolicyAuthorizations(ctx, query)
		if err != nil {
			return nil, 0, fmt.Errorf("查询策略授权: %w", err)
		}
		return append(roles, policies...), roleCount + policyCount, nil
	default:
		return []domain.Authorization{}, 0, nil
	}
}

func (s *permissionService) listRoleAuthorizations(ctx context.Context, query domain.AuthorizationQuery) ([]domain.Authorization, int64, error) {
	tid := ctxutil.GetTenantID(ctx).Int64()
	bindings, total, err := s.permRepo.ListRoleBindings(ctx, tid, query.Offset, query.Limit, query.SubType.Prefix(), domain.PrefixRole, query.Keyword)
	if err != nil {
		return nil, 0, fmt.Errorf("查询角色绑定: %w", err)
	}
	// 角色关系展示编码，绑定中的两个 URN 已包含全部展示信息。
	return lo.Map(bindings, func(binding domain.RoleBinding, _ int) domain.Authorization {
		a := domain.Authorization{ID: binding.ID, Subject: domain.ParseSubject(binding.SubjectURN), Target: domain.ParseSubject(binding.TargetURN)}
		a.FormatGovernance(domain.EntityMetadata{}, domain.EntityMetadata{})
		return a
	}), total, nil
}

func (s *permissionService) listPolicyAuthorizations(ctx context.Context, query domain.AuthorizationQuery) ([]domain.Authorization, int64, error) {
	assignments, total, err := s.policySvc.ListAssignments(ctx, query.Offset, query.Limit, query.SubType.SubjectType(), query.Keyword, query.ObjType.PolicyType())
	if err != nil {
		return nil, 0, fmt.Errorf("查询策略分配: %w", err)
	}
	if len(assignments) == 0 {
		return []domain.Authorization{}, total, nil
	}
	codes := lo.Map(assignments, func(a domain.SubjectPolicyAssignment, _ int) string { return a.PolicyCode })
	policies, err := s.policySvc.ListByCodes(ctx, lo.Uniq(codes))
	if err != nil {
		return nil, 0, fmt.Errorf("查询策略详情: %w", err)
	}
	metadata := lo.SliceToMap(policies, func(p domain.Policy) (string, domain.EntityMetadata) {
		return p.Code, domain.EntityMetadata{Name: p.Name, Desc: p.Desc, Type: uint8(p.Type)}
	})
	return lo.Map(assignments, func(item domain.SubjectPolicyAssignment, _ int) domain.Authorization {
		a := domain.Authorization{ID: item.ID, Ctime: item.Ctime, Subject: domain.Subject{Type: item.SubType, ID: item.SubCode}, Target: domain.Subject{Type: domain.SubjectTypePolicy, ID: item.PolicyCode}}
		a.FormatGovernance(domain.EntityMetadata{}, metadata[item.PolicyCode])
		return a
	}), total, nil
}

func (s *permissionService) GetPolicySummary(ctx context.Context, p domain.Policy) (domain.PolicySummary, error) {
	// 针对单条策略，复用批量逻辑以保持行为一致且易于维护
	res, err := s.GetPoliciesSummary(ctx, []domain.Policy{p})
	if err != nil {
		return domain.PolicySummary{}, err
	}
	if len(res) == 0 {
		return domain.PolicySummary{}, nil
	}
	return res[0], nil
}

func (s *permissionService) GetPoliciesSummary(ctx context.Context, policies []domain.Policy) ([]domain.PolicySummary, error) {
	if len(policies) == 0 {
		return []domain.PolicySummary{}, nil
	}

	// 1. 提取所有涉及的 Action 以便批量拉取元数据
	var allActions []string
	for _, p := range policies {
		allActions = append(allActions, p.CollectActions()...)
	}

	// 2. 并行获取三组核心底座数据 (仅执行一次)
	perms, serviceTotal, svcMetas, err := s.fetchPolicySummaryData(ctx, allActions)
	if err != nil {
		return nil, err
	}

	// 3. 预构建索引字典 (Code -> Name)
	svcNameMap := lo.SliceToMap(svcMetas, func(s domain.Service) (string, string) {
		return s.Code, s.Name
	})
	permMap := lo.SliceToMap(perms, func(p domain.Permission) (string, domain.Permission) { return p.Code, p })

	// 4. 迭代组装每个 Policy 的摘要结果
	results := make([]domain.PolicySummary, 0, len(policies))
	for _, p := range policies {
		results = append(results, assemblePolicySummary(p, permMap, serviceTotal, svcNameMap))
	}

	return results, nil
}

// assemblePolicySummary 内存级组装单个策略摘要
func assemblePolicySummary(
	p domain.Policy,
	permMap map[string]domain.Permission, // permMap 包含本次批次涉及的所有权限
	serviceTotal map[string]int64,
	svcNameMap map[string]string) domain.PolicySummary {

	// 1. 获取所有命中的权限点及其对应的效果
	type analyzedPerm struct {
		perm   domain.Permission
		effect domain.Effect
	}
	var analyzed []analyzedPerm
	for _, perm := range permMap {
		if stmt, ok := p.FindApplicableStatement(perm.Code); ok {
			analyzed = append(analyzed, analyzedPerm{perm: perm, effect: stmt.Effect})
		}
	}

	// 2. 按 (服务ID + 效果) 进行二级聚合
	// 这样同一个服务（如 IAM）的 ALLOW 和 DENY 会被拆分成两组
	groups := lo.GroupBy(analyzed, func(ap analyzedPerm) string {
		return fmt.Sprintf("%s:%s", ap.perm.Service, ap.effect)
	})

	// 3. 构建服务摘要列表
	summaries := lo.MapToSlice(groups, func(_ string, aps []analyzedPerm) domain.PolicyServiceSummary {
		svcCode := aps[0].perm.Service
		effect := aps[0].effect

		scope := p.ResolveResourceScope(svcCode)
		total := serviceTotal[svcCode]
		count := int64(len(aps))

		level := domain.AccessLevelPartial
		// 只有在 ALLOW 且 覆盖全量资源时才标记为 ALL 访问
		if effect == domain.Allow && count >= total && scope == "*" {
			level = domain.AccessLevelAll
		}

		svcName := svcCode
		if name, ok := svcNameMap[svcCode]; ok {
			svcName = name
		}

		return domain.PolicyServiceSummary{
			ServiceCode:   svcCode,
			ServiceName:   svcName,
			Effect:        effect,
			Level:         level,
			GrantedCount:  int(count),
			TotalCount:    int(total),
			ResourceScope: scope,
			Actions: lo.Map(aps, func(ap analyzedPerm, _ int) domain.GrantedAction {
				stmt, _ := p.FindApplicableStatement(ap.perm.Code)
				return domain.GrantedAction{
					Code:        ap.perm.Code,
					Name:        ap.perm.Name,
					Group:       ap.perm.Group,
					Effect:      ap.effect,
					Resource:    stmt.Resource,
					Condition:   stmt.Condition,
					AccessScope: stmt.AccessScope,
				}
			}),
		}
	})

	return domain.PolicySummary{Policy: p, Services: summaries}
}

// fetchPolicySummaryData 并行获取策略摘要分析所需的三组基础数据
func (s *permissionService) fetchPolicySummaryData(ctx context.Context, actions []string) (
	[]domain.Permission, map[string]int64, []domain.Service, error,
) {
	var (
		eg           errgroup.Group
		perms        []domain.Permission
		serviceTotal map[string]int64
		svcMetas     []domain.Service
	)

	eg.Go(func() error {
		var err error
		// 优化：如果包含通配符 "*"，则拉取全量权限点以进行完整分析
		if lo.Contains(actions, "*") {
			perms, err = s.permRepo.ListAllPermissions(ctx)
		} else {
			perms, err = s.permRepo.FindByActions(ctx, lo.Uniq(actions))
		}
		return err
	})

	eg.Go(func() error {
		var err error
		serviceTotal, err = s.permRepo.CountByService(ctx)
		return err
	})

	eg.Go(func() error {
		var err error
		svcMetas, err = s.resourceSvc.ListServices(ctx)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nil, nil, nil, err
	}

	return perms, serviceTotal, svcMetas, nil
}
