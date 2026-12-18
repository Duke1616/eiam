package permission

import (
	"context"

	"github.com/Duke1616/eiam/internal/authz"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/pkg/searcher"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/service/policy"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/internal/service/role"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/casbin/casbin/v2"
)

type IAPIAuthorizer interface {
	CheckAPIDecision(ctx context.Context, username, serviceName, method, path string) (pbac.Decision, error)
}

// IPermissionService 权限逻辑中心
//
//go:generate mockgen -source=./permission.go -package=permissionmocks -destination=./mocks/permission.mock.go -typed IPermissionService
type IPermissionService interface {
	IAPIAuthorizer

	// --- 1. 鉴权决策 (Runtime) ---

	// CheckPermission 用户是否拥有在该租户下对具体 URN 的特定 Action 权限
	CheckPermission(ctx context.Context, username string, action, resourceURN string) (bool, error)
	// GetAuthorizedMenus 过滤用户拥有的前端菜单
	GetAuthorizedMenus(ctx context.Context, username string) (domain.MenuTree, error)
	// GetAuthorizedMenusByPlatform 按指定平台或服务过滤用户拥有的前端菜单
	GetAuthorizedMenusByPlatform(ctx context.Context, username, platform string) (domain.MenuTree, error)
	// GetAuthorizedCodes 获取用户拥有的所有逻辑权限代码 (离散化列表，用于前端显隐控制)
	GetAuthorizedCodes(ctx context.Context, username string) ([]string, error)

	// --- 2. 能力中心 (Admin) ---

	// CreatePermission 注册一个全局标准功能 (如 iam:user:view)
	CreatePermission(ctx context.Context, p domain.Permission) (int64, error)
	// GetByCode 获取能力项元数据
	GetByCode(ctx context.Context, code string) (domain.Permission, error)
	// GetPermissionManifest 获取归一化的权限资产清单
	GetPermissionManifest(ctx context.Context) (domain.PermissionManifest, error)
	// GetMenusByURNs 批量查询指定 URN 的菜单资产
	GetMenusByURNs(ctx context.Context, urns []string) ([]domain.Menu, error)
	// BindResourcesToPermission 定义该功能码涵盖哪些物理资源 URN
	BindResourcesToPermission(ctx context.Context, permId int64, permCode string, resURNs []string) error

	// --- 3. 关系管理 (Relation) ---

	// AssignRoleToUser 绑定用户与角色
	AssignRoleToUser(ctx context.Context, username string, roleCode string) (bool, error)
	// AssignRolesToUser 批量绑定用户与角色
	AssignRolesToUser(ctx context.Context, usernames []string, roleCodes []string) (bool, error)
	// RemoveRoleFromUser 移除用户与角色的绑定
	RemoveRoleFromUser(ctx context.Context, username string, roleCode string) (bool, error)
	// RemoveRolesFromUser 批量移除用户与角色的绑定
	RemoveRolesFromUser(ctx context.Context, usernames []string, roleCodes []string) (bool, error)
	// RevokeUserAuthorizations 跨租户撤销该用户的全部授权关系 (角色/用户组关系与策略挂载)
	RevokeUserAuthorizations(ctx context.Context, username string) error
	// GetRolesForUser 获取用户的有效角色 (包含隐式继承树中所有的角色)
	GetRolesForUser(ctx context.Context, username string) ([]string, error)
	// AssignUsersToRole 批量将用户分配给角色
	AssignUsersToRole(ctx context.Context, roleCode string, usernames []string) (bool, error)
	// AddRoleInheritance 建立角色继承关系 (roleCode 继承 parentRoleCode)
	AddRoleInheritance(ctx context.Context, roleCode string, parentRoleCode string) (bool, error)
	// RemoveRoleInheritance 移除角色继承关系
	RemoveRoleInheritance(ctx context.Context, roleCode string, parentRoleCode string) (bool, error)
	// GetParentRoles 获取指定角色的直接父角色
	GetParentRoles(ctx context.Context, roleCode string) ([]domain.InheritanceInfo, error)

	// AssignPolicyToUser 直接给用户绑定特定的策略
	AssignPolicyToUser(ctx context.Context, username string, policyCode string) error
	// AssignPolicyToRole 给角色挂载特定的策略
	AssignPolicyToRole(ctx context.Context, roleCode, policyCode string) error
	// GetImplicitSubjectsForUser 解析用户的有效身份图谱 (递归获取所有相关的 Role 和 Policy ID)
	GetImplicitSubjectsForUser(ctx context.Context, username string) ([]string, error)
	// ListAuthorizations 获取授权关系列表 (聚合显示)
	ListAuthorizations(ctx context.Context, query domain.AuthorizationQuery) ([]domain.Authorization, int64, error)
	// SearchSubjects 搜索主体 (用户/组/角色)
	SearchSubjects(ctx context.Context, keyword string, subType string, offset, limit int64) ([]domain.Subject, int64, error)
	// GetPolicySummary 获取策略的服务化摘要
	GetPolicySummary(ctx context.Context, p domain.Policy) (domain.PolicySummary, error)
	// GetPoliciesSummary 批量获取策略的服务化摘要 (性能优化版)
	GetPoliciesSummary(ctx context.Context, policies []domain.Policy) ([]domain.PolicySummary, error)
}

type permissionService struct {
	bindings    repository.IRoleBindingRepository
	resourceSvc resource.IResourceService
	roleSvc     role.IRoleService
	permRepo    repository.IPermissionRepository
	policySvc   policy.IPolicyService
	authorizer  authz.IAuthorizer
	boundary    authz.IBoundaryChecker
	enforcer    *casbin.SyncedEnforcer
	tenantRepo  repository.ITenantRepository
	userRepo    repository.IUserRepository
	registry    searcher.ISubjectRegistry
}

func NewPermissionService(
	en *casbin.SyncedEnforcer,
	policySvc policy.IPolicyService,
	roleSvc role.IRoleService,
	registry searcher.ISubjectRegistry,
	resourceSvc resource.IResourceService,
	permRepo repository.IPermissionRepository,
	auth authz.IAuthorizer,
	boundary authz.IBoundaryChecker,
	tenantRepo repository.ITenantRepository,
	userRepo repository.IUserRepository,
	bindings repository.IRoleBindingRepository,
) IPermissionService {
	if en == nil {
		panic("权限服务初始化失败: Casbin Enforcer 为空，请检查数据库与配置文件")
	}

	return &permissionService{
		bindings:    bindings,
		resourceSvc: resourceSvc,
		roleSvc:     roleSvc,
		permRepo:    permRepo,
		policySvc:   policySvc,
		authorizer:  auth,
		boundary:    boundary,
		enforcer:    en,
		tenantRepo:  tenantRepo,
		userRepo:    userRepo,
		registry:    registry,
	}
}
