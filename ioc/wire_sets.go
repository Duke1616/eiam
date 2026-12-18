package ioc

import (
	"github.com/Duke1616/eiam/internal/authz"
	auditevt "github.com/Duke1616/eiam/internal/event/audit"
	"github.com/Duke1616/eiam/internal/grpc"
	"github.com/Duke1616/eiam/internal/pkg/middleware"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/repository/cache"
	"github.com/Duke1616/eiam/internal/repository/dao"
	auditsvc "github.com/Duke1616/eiam/internal/service/audit"
	deptsvc "github.com/Duke1616/eiam/internal/service/department"
	"github.com/Duke1616/eiam/internal/service/discovery"
	groupsvc "github.com/Duke1616/eiam/internal/service/group"
	idpsvc "github.com/Duke1616/eiam/internal/service/idp"
	cassvc "github.com/Duke1616/eiam/internal/service/idp/cas"
	claimssvc "github.com/Duke1616/eiam/internal/service/idp/claims"
	oidcsvc "github.com/Duke1616/eiam/internal/service/idp/oidc"
	samlsvc "github.com/Duke1616/eiam/internal/service/idp/saml"
	invitationsvc "github.com/Duke1616/eiam/internal/service/invitation"
	"github.com/Duke1616/eiam/internal/service/permission"
	policysvc "github.com/Duke1616/eiam/internal/service/policy"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/internal/service/resource/ingestion"
	role "github.com/Duke1616/eiam/internal/service/role"
	tenantsvc "github.com/Duke1616/eiam/internal/service/tenant"
	tokensvc "github.com/Duke1616/eiam/internal/service/token"
	usersvc "github.com/Duke1616/eiam/internal/service/user"
	"github.com/Duke1616/eiam/internal/service/user/ldap"
	"github.com/Duke1616/eiam/internal/service/user/linkage"
	"github.com/Duke1616/eiam/internal/service/user/passkey"
	audithdl "github.com/Duke1616/eiam/internal/web/audit"
	depthdl "github.com/Duke1616/eiam/internal/web/department"
	discoveryhdl "github.com/Duke1616/eiam/internal/web/discovery"
	grouphdl "github.com/Duke1616/eiam/internal/web/group"
	idhdl "github.com/Duke1616/eiam/internal/web/identity_source"
	idphdl "github.com/Duke1616/eiam/internal/web/idp"
	invitationhdl "github.com/Duke1616/eiam/internal/web/invitation"
	permissionhdl "github.com/Duke1616/eiam/internal/web/permission"
	"github.com/Duke1616/eiam/internal/web/policy"
	rolehdl "github.com/Duke1616/eiam/internal/web/role"
	tenanthdl "github.com/Duke1616/eiam/internal/web/tenant"
	userhdl "github.com/Duke1616/eiam/internal/web/user"
	pkgmiddleware "github.com/Duke1616/eiam/pkg/web/middleware"
	"github.com/RediSearch/redisearch-go/v2/redisearch"
	"github.com/google/wire"
)

// InitLdapUserCache 构造 LDAP 用户检索专用缓存适配器
func InitLdapUserCache(conn *redisearch.Client) cache.RedisearchLdapUserCache {
	return cache.NewRedisearchLdapUserCache(conn)
}

// InitLinkageRegistry 装配外部身份源联动适配器。
// 外部身份源尚未开放写权限前不注册任何适配器，预览统一按不可联动回传。
func InitLinkageRegistry() *linkage.Registry {
	return linkage.NewRegistry()
}

// InitPermissionHandler 构造权限管理 Handler 并注入 OIDC AccessToken 校验器
func InitPermissionHandler(
	svc permission.IPermissionService,
	tokenSvc tokensvc.IPersonalTokenService,
	matcher middleware.IAuditMatcher,
	oidcSvc oidcsvc.IOidcService,
) *permissionhdl.Handler {
	return permissionhdl.NewHandler(svc, tokenSvc, matcher, permissionhdl.WithOidcTokenVerifier(oidcSvc))
}

var (
	// BaseSet 基础设施与全局配置 Provider 集合
	BaseSet = wire.NewSet(
		InitDB,
		InitRedis,
		InitSession,
		InitRoleWatcher,
		InitRoleNotifier,
		InitCasbin,
		InitListener,
		InitOPA,
		InitEtcd,
		InitDLock,
		InitRegistry,
		InitCapabilityRegistry,

		// LDAP 基础设施
		InitRedisSearch,
		InitCredentialProviders,

		// 其他全局配置注入
		InitServiceConfig,
		InitCryptoManager,
		InitAuditConfig,
		InitAuditMatcher,
	)

	// UserSet 用户管理、身份源与多因素认证模块 Provider 集合
	UserSet = wire.NewSet(
		InitLdapUserCache,
		cache.NewUserCache,
		cache.NewIdentitySourceCache,
		dao.NewUserDAO,
		dao.NewIdentitySourceDAO,
		dao.NewPersonalTokenDAO,
		repository.NewUserRepository,
		repository.NewIdentitySourceRepository,
		repository.NewPersonalTokenRepository,
		usersvc.NewAuthCoordinator,
		usersvc.NewUserService,
		usersvc.NewLifecycleService,
		InitLinkageRegistry,
		tokensvc.NewPersonalTokenService,
		passkey.NewPasskeyService,
		ldap.NewLdapService,
		InitIdentitySourceService,
		userhdl.NewUserHandler,
		idhdl.NewHandler,
	)

	// TenantSet 多租户空间与租户 API 密钥模块 Provider 集合
	TenantSet = wire.NewSet(
		dao.NewTenantDAO,
		dao.NewTenantKeyDAO,
		repository.NewTenantRepository,
		repository.NewTenantKeyRepository,
		tenantsvc.NewTenantService,
		tenantsvc.NewTenantKeyService,
		tenanthdl.NewHandler,
	)

	// RoleSet 角色治理与继承图谱模块 Provider 集合
	RoleSet = wire.NewSet(
		cache.NewRoleCache,
		dao.NewRoleDAO,
		repository.NewRoleRepository,
		role.NewRoleService,
		rolehdl.NewHandler,
	)

	// PermissionSet 权限管理、边界校验与 PBAC 策略模块 Provider 集合
	PermissionSet = wire.NewSet(
		cache.NewPermissionCache,
		cache.NewPolicyCache,
		dao.NewPermissionDAO,
		dao.NewPolicyDAO,
		repository.NewPermissionRepository,
		repository.NewRoleBindingRepository,
		repository.NewPolicyRepository,
		permission.NewPermissionService,
		authz.NewBoundaryChecker,
		policysvc.NewPolicyService,
		InitPermissionHandler,
		policy.NewHandler,
	)

	// DepartmentSet 部门组织架构模块 Provider 集合
	DepartmentSet = wire.NewSet(
		dao.NewDepartmentDAO,
		repository.NewDepartmentRepository,
		deptsvc.NewDepartmentService,
		depthdl.NewHandler,
	)

	// GroupSet 用户组治理模块 Provider 集合
	GroupSet = wire.NewSet(
		dao.NewGroupDAO,
		repository.NewGroupRepository,
		groupsvc.NewGroupService,
		grouphdl.NewHandler,
	)

	// InvitationSet 租户成员邀请与审批模块 Provider 集合
	InvitationSet = wire.NewSet(
		dao.NewInvitationDAO,
		repository.NewInvitationRepository,
		invitationsvc.NewInvitationService,
		invitationhdl.NewHandler,
	)

	// ResourceSet 统一资产对账、元数据发现与令牌服务模块 Provider 集合
	ResourceSet = wire.NewSet(
		cache.NewDiscoveryCache,
		cache.NewResourceCache,
		dao.NewResourceDAO,
		dao.NewServiceDAO,
		repository.NewResourceRepository,
		repository.NewServiceRepository,
		resource.NewResourceService,
		resource.NewResourceInitializer,
		ingestion.NewEngine,
		discovery.NewWorker,
		discovery.NewDiscoveryService,
		discovery.NewTokenService,
		discoveryhdl.NewHandler,
	)

	// AuditSet 安全审计流消息队列、缓冲消费与查询模块 Provider 集合
	AuditSet = wire.NewSet(
		dao.NewAuditDAO,
		repository.NewAuditRepository,
		auditevt.NewProducer,
		auditevt.NewConsumer,
		auditsvc.NewService,
		audithdl.NewHandler,
	)

	// WebSet HTTP 中间件、能力注册与 Web 服务装配集合
	WebSet = wire.NewSet(
		InitProviders,
		InitSearchSubjectProviders,
		InitTasks,
		InitGinMiddlewares,
		pkgmiddleware.NewTenancyBuilder,
		initWebRoutes,
		InitGinWebServer,
	)

	// GrpcSet gRPC 内部服务端点装配集合
	GrpcSet = wire.NewSet(
		grpc.NewUserServer,
		grpc.NewTenantServiceServer,
		grpc.NewDepartmentServer,
		grpc.NewServiceDirectoryServer,
		InitGrpcServer,
	)

	// TokenCliSet CLI 命令行 Token 生成工具专用轻量 Provider 集合 (仅依赖 DB)
	TokenCliSet = wire.NewSet(
		dao.NewTenantKeyDAO,
		dao.NewServiceDAO,
		repository.NewTenantKeyRepository,
		repository.NewServiceRepository,
		discovery.NewTokenService,
	)

	// IdpSet 统一身份提供商 (IdP / OIDC & CAS & SAML Provider) 模块 Provider 集合
	IdpSet = wire.NewSet(
		cache.NewOidcCache,
		cache.NewCasCache,
		cache.NewSamlCache,
		dao.NewApplicationDAO,
		repository.NewApplicationRepository,
		idpsvc.NewApplicationService,
		claimssvc.NewClaimsResolver,
		oidcsvc.NewService,
		cassvc.NewCasService,
		InitIdPConfig,
		InitKeyManager,
		InitSamlCertManager,
		samlsvc.NewSamlService,
		idphdl.NewHandler,
	)
)
