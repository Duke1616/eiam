package authz

import (
	"context"
	"fmt"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/samber/lo"
)

// IBoundaryChecker 能力边界校验器
type IBoundaryChecker interface {
	// ValidateActionScopes 校验一组动作代码是否在当前租户的授权范围内
	ValidateActionScopes(ctx context.Context, actions []string) error
	// ValidateServiceOwnership 校验动作所属服务是否在当前租户可见的服务目录内
	ValidateServiceOwnership(ctx context.Context, actions []string) error
	// GetForbiddenActions 返回给定 actions 中，当前租户无权使用的动作列表 (批量优化版)
	GetForbiddenActions(ctx context.Context, actions []string) ([]string, error)
}

type boundaryChecker struct {
	permRepo repository.IPermissionRepository
	svcRepo  repository.IServiceRepository
}

func NewBoundaryChecker(permRepo repository.IPermissionRepository, svcRepo repository.IServiceRepository) IBoundaryChecker {
	return &boundaryChecker{permRepo: permRepo, svcRepo: svcRepo}
}

func (c *boundaryChecker) ValidateActionScopes(ctx context.Context, actions []string) error {
	forbidden, err := c.GetForbiddenActions(ctx, actions)
	if err != nil {
		return fmt.Errorf("校验权限范围: %w", err)
	}
	if len(forbidden) > 0 {
		return errs.ErrForbidden
	}
	return nil
}

// ValidateServiceOwnership 权限点与接口资产都是全局表，租户边界只能靠服务归属划定。
// 只在授权入口校验：策略与角色一旦写不进外部服务的动作，决策链路就不必再重复查询服务目录。
func (c *boundaryChecker) ValidateServiceOwnership(ctx context.Context, actions []string) error {
	if len(actions) == 0 {
		return nil
	}

	services, err := c.svcRepo.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("查询服务目录: %w", err)
	}
	visible := lo.SliceToMap(services, func(s domain.Service) (string, struct{}) { return s.Code, struct{}{} })

	for _, action := range actions {
		// 动作码形如 service:module:action；无法归属到具体服务的通配动作不做归属判定
		service, _, ok := strings.Cut(action, ":")
		if !ok || service == "" || service == "*" {
			continue
		}
		if _, ok = visible[service]; !ok {
			return fmt.Errorf("服务 [%s] 不在当前租户空间内: %w", service, errs.ErrServiceNotVisible)
		}
	}

	return nil
}

func (c *boundaryChecker) GetForbiddenActions(ctx context.Context, actions []string) ([]string, error) {
	if ctxutil.GetTenantID(ctx).Int64() == ctxutil.SystemTenantID || len(actions) == 0 {
		return nil, nil
	}

	perms, err := c.permRepo.FindByActions(ctx, actions)
	if err != nil {
		return nil, fmt.Errorf("查询权限范围: %w", err)
	}

	var forbidden []string
	for _, p := range perms {
		if p.Scope == domain.ScopeSystem {
			forbidden = append(forbidden, p.Code)
		}
	}

	return forbidden, nil
}
