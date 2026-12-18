//go:build wireinject

package testioc

import (
	"github.com/Duke1616/eiam/internal/authz"
	"github.com/Duke1616/eiam/internal/pkg/searcher"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/repository/cache"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/Duke1616/eiam/internal/service/permission"
	policysvc "github.com/Duke1616/eiam/internal/service/policy"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/internal/service/role"
	"github.com/Duke1616/eiam/internal/service/tenant"
	mainioc "github.com/Duke1616/eiam/ioc"
	"github.com/google/wire"
)

// ProvideTestSubjectRegistry 提供测试环境下空的主体注册中心
func ProvideTestSubjectRegistry() searcher.ISubjectRegistry {
	return searcher.NewSubjectRegistry()
}

func InitPermissionSuiteDeps() (*PermissionSuiteDeps, error) {
	wire.Build(
		// 基础组件：使用 testioc 本地定义的 InitDB 和 InitRedis (与生产隔离)
		InitDB,
		InitRedis,
		mainioc.InitRoleWatcher,
		mainioc.InitRoleNotifier,
		mainioc.InitCasbin,
		mainioc.InitOPA,
		ProvideTestSubjectRegistry,

		// Cache
		cache.NewUserCache,
		cache.NewResourceCache,
		cache.NewPermissionCache,
		cache.NewPolicyCache,
		cache.NewRoleCache,

		// DAOs
		dao.NewTenantDAO,
		dao.NewTenantKeyDAO,
		dao.NewRoleDAO,
		dao.NewResourceDAO,
		dao.NewPermissionDAO,
		dao.NewPolicyDAO,
		dao.NewServiceDAO,
		dao.NewUserDAO,

		// Repositories
		repository.NewTenantRepository,
		repository.NewTenantKeyRepository,
		repository.NewRoleRepository,
		repository.NewResourceRepository,
		repository.NewPermissionRepository,
		repository.NewRoleBindingRepository,
		repository.NewPolicyRepository,
		repository.NewServiceRepository,
		repository.NewUserRepository,

		// Services
		role.NewRoleService,
		resource.NewResourceService,
		permission.NewPermissionService,
		policysvc.NewPolicyService,
		authz.NewBoundaryChecker,
		tenant.NewTenantService,
		tenant.NewTenantKeyService,

		// 组装返回结构
		wire.Struct(new(PermissionSuiteDeps), "*"),
	)
	return new(PermissionSuiteDeps), nil
}
