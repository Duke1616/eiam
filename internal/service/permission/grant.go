package permission

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/samber/lo"
)

func (s *permissionService) AssignRoleToUser(ctx context.Context, username string, roleCode string) (bool, error) {
	return s.AssignRolesToUser(ctx, []string{username}, []string{roleCode})
}

func (s *permissionService) AssignRolesToUser(ctx context.Context, usernames []string, roleCodes []string) (bool, error) {
	if len(usernames) == 0 || len(roleCodes) == 0 {
		return true, nil
	}

	usernames = lo.Uniq(usernames)
	roleCodes = lo.Uniq(roleCodes)
	if slices.Contains(usernames, "") {
		return false, errs.ErrInvalidUser
	}
	if slices.Contains(roleCodes, "") {
		return false, errs.ErrRoleNotFound
	}
	roles, err := s.roleSvc.ListByIncludeCodes(ctx, roleCodes)
	if err != nil {
		return false, fmt.Errorf("查询待授权角色: %w", err)
	}
	found := lo.KeyBy(roles, func(r domain.Role) string { return r.Code })
	for _, code := range roleCodes {
		if _, ok := found[code]; !ok {
			return false, errs.ErrRoleNotFound
		}
	}
	tid := ctxutil.GetTenantID(ctx).Int64()
	if tid <= 0 {
		return false, errs.ErrForbidden
	}
	err = s.userRepo.WithActiveUsers(ctx, usernames, func(txCtx context.Context) error {
		bindings := lo.FlatMap(usernames, func(username string, _ int) []domain.RoleBinding {
			return lo.Map(roleCodes, func(code string, _ int) domain.RoleBinding {
				return domain.RoleBinding{TenantID: tid, SubjectURN: domain.UserSubject(username), TargetURN: domain.RoleSubject(code)}
			})
		})
		return s.bindings.Insert(txCtx, bindings)
	})
	return err == nil, err
}

func (s *permissionService) AssignUsersToRole(ctx context.Context, roleCode string, usernames []string) (bool, error) {
	return s.AssignRolesToUser(ctx, usernames, []string{roleCode})
}

func (s *permissionService) RemoveRoleFromUser(ctx context.Context, username string, roleCode string) (bool, error) {
	return s.RemoveRolesFromUser(ctx, []string{username}, []string{roleCode})
}

func (s *permissionService) RemoveRolesFromUser(ctx context.Context, usernames []string, roleCodes []string) (bool, error) {
	if len(usernames) == 0 || len(roleCodes) == 0 {
		return true, nil
	}

	// 1. 个人空间防自锁安全红线校验
	if err := s.validatePersonalTenantAdmin(ctx, usernames, roleCodes); err != nil {
		return false, err
	}

	subjects := lo.Map(lo.Uniq(usernames), func(u string, _ int) string { return domain.UserSubject(u) })
	targets := lo.Map(lo.Uniq(roleCodes), func(code string, _ int) string { return domain.RoleSubject(code) })
	err := s.bindings.Remove(ctx, subjects, targets)
	return err == nil, err
}

// RevokeUserAuthorizations 删除账号时使用：必须跨租户清除该用户作为主体的全部关系，
// 否则同名账号重建后会直接继承旧角色与旧策略
func (s *permissionService) RevokeUserAuthorizations(ctx context.Context, username string) error {
	if username == "" {
		return nil
	}

	if err := s.policySvc.DetachAllFromUser(ctx, username); err != nil {
		return fmt.Errorf("清除用户策略挂载失败: %w", err)
	}

	// 主体行锁仍然有效，同名账号须等删除提交后才能重建。
	if err := s.bindings.PurgeUser(ctx, username); err != nil {
		return fmt.Errorf("清除用户角色关系失败: %w", err)
	}

	return nil
}

// validatePersonalTenantAdmin 校验是否在个人空间下试图解绑主人的 admin 角色
func (s *permissionService) validatePersonalTenantAdmin(ctx context.Context, usernames []string, roleCodes []string) error {
	tid := ctxutil.GetTenantID(ctx)
	tenant, err := s.tenantRepo.FindById(ctx, tid.Int64())
	if err != nil {
		return err
	}

	if !slices.Contains(roleCodes, "admin") {
		return nil
	}
	if ownerID, ok := domain.PersonalTenantOwner(tenant.Code); ok {
		account, err := s.userRepo.FindById(ctx, ownerID)
		if err != nil {
			return fmt.Errorf("查找个人空间所有者: %w", err)
		}
		if slices.Contains(usernames, account.Username) {
			return errs.ErrPersonalTenantAdminUnassignForbidden
		}
	} else if strings.HasSuffix(tenant.Code, "-personal") &&
		slices.Contains(usernames, strings.TrimSuffix(tenant.Code, "-personal")) {
		return errs.ErrPersonalTenantAdminUnassignForbidden
	}

	return nil
}

func (s *permissionService) AddRoleInheritance(ctx context.Context, roleCode string, parentRoleCode string) (bool, error) {
	// 1. 基础校验：严禁自继承
	if roleCode == parentRoleCode {
		return false, errs.ErrRoleSelfInheritance
	}

	tid := ctxutil.GetTenantID(ctx).Int64()
	if tid <= 0 {
		return false, errs.ErrForbidden
	}
	child, parent := domain.RoleSubject(roleCode), domain.RoleSubject(parentRoleCode)
	err := s.bindings.WithRoleGraph(ctx, func(txCtx context.Context, parents map[string][]string) error {
		if _, ok := parents[child]; !ok {
			return errs.ErrRoleNotFound
		}
		if _, ok := parents[parent]; !ok {
			return errs.ErrRoleNotFound
		}
		if reachesRole(parents, parent, child) {
			return errs.ErrRoleCycleInheritance
		}
		return s.bindings.Insert(txCtx, []domain.RoleBinding{{TenantID: tid, SubjectURN: child, TargetURN: parent}})
	})
	return err == nil, err
}

func reachesRole(parents map[string][]string, start, target string) bool {
	pending := []string{start}
	seen := make(map[string]bool)
	for len(pending) > 0 {
		n := len(pending) - 1
		current := pending[n]
		pending = pending[:n]
		if current == target {
			return true
		}
		if seen[current] {
			continue
		}
		seen[current] = true
		pending = append(pending, parents[current]...)
	}
	return false
}

func (s *permissionService) RemoveRoleInheritance(ctx context.Context, roleCode string, parentRoleCode string) (bool, error) {
	// 1. 获取角色详情以核实类型
	child, err := s.roleSvc.GetByCode(ctx, roleCode)
	if err != nil {
		return false, err
	}
	parent, err := s.roleSvc.GetByCode(ctx, parentRoleCode)
	if err != nil {
		return false, err
	}

	// 2. 强校验：如果两者都是系统预设角色，则严禁移除关系
	if child.Type == domain.RoleTypeSystem && parent.Type == domain.RoleTypeSystem {
		return false, errs.ErrImmutableInheritance
	}

	err = s.bindings.Remove(ctx, []string{domain.RoleSubject(roleCode)}, []string{domain.RoleSubject(parentRoleCode)})
	return err == nil, err
}

func (s *permissionService) GetParentRoles(ctx context.Context, roleCode string) ([]domain.InheritanceInfo, error) {
	tid := ctxutil.GetTenantID(ctx).String()
	sub := domain.RoleSubject(roleCode)

	// 查询本角色详情以获取其类型
	currentRole, err := s.roleSvc.GetByCode(ctx, roleCode)
	if err != nil {
		return nil, err
	}

	// 1. 获取直接父角色 (第一层)
	directParents, err := s.enforcer.GetRolesForUser(sub, tid)
	if err != nil {
		return nil, err
	}
	directMap := lo.SliceToMap(directParents, func(item string) (string, bool) {
		return item, true
	})

	// 2. 获取隐含的所有父角色 (递归全量)
	allParents, err := s.enforcer.GetImplicitRolesForUser(sub, tid)
	if err != nil {
		return nil, err
	}

	// 提前拉取所有父角色的详细信息，用于判定 Type
	parentCodes := lo.Map(allParents, func(p string, _ int) string {
		return domain.ExtractRoleCode(p)
	})
	parents, err := s.roleSvc.ListByIncludeCodes(ctx, lo.Uniq(parentCodes))
	if err != nil {
		return nil, fmt.Errorf("查询父角色类型: %w", err)
	}
	parentTypeMap := lo.SliceToMap(parents, func(r domain.Role) (string, uint8) { return r.Code, r.Type })

	// 3. 组装并去重
	var infos []domain.InheritanceInfo
	seen := make(map[string]bool)
	for _, p := range allParents {
		if p == sub || seen[p] {
			continue
		}
		seen[p] = true
		pc := domain.ExtractRoleCode(p)

		// 判定逻辑：如果本角色和父角色都是系统角色 (Type=1)，则标记为不可变
		isImmutable := currentRole.Type == domain.RoleTypeSystem && parentTypeMap[pc] == domain.RoleTypeSystem

		infos = append(infos, domain.InheritanceInfo{
			Code:        pc,
			IsDirect:    directMap[p],
			IsImmutable: isImmutable,
		})
	}

	return infos, nil
}

// GetRolesForUser 获取用户当前拥有的所有角色清单 (含继承关系)
func (s *permissionService) GetRolesForUser(ctx context.Context, username string) ([]string, error) {
	tid := ctxutil.GetTenantID(ctx).String()

	roles, err := s.enforcer.GetImplicitRolesForUser(domain.UserSubject(username), tid)
	if err != nil {
		return nil, err
	}

	return lo.Uniq(roles), nil
}

func (s *permissionService) AssignPolicyToUser(ctx context.Context, username string, policyCode string) error {
	return s.policySvc.AttachPolicyToUser(ctx, username, policyCode)
}

func (s *permissionService) AssignPolicyToRole(ctx context.Context, roleCode, policyCode string) error {
	return s.policySvc.AttachPolicyToRole(ctx, roleCode, policyCode)
}

func (s *permissionService) GetImplicitSubjectsForUser(ctx context.Context, username string) ([]string, error) {
	roles, err := s.GetRolesForUser(ctx, username)
	if err != nil {
		return nil, err
	}
	// Casbin 已返回带类型前缀的主体，用户组也应保留原始类型。
	return roles, nil
}
