package user

import (
	idsource "github.com/Duke1616/eiam/internal/service/identity_source"
	permsvc "github.com/Duke1616/eiam/internal/service/permission"
	"github.com/Duke1616/eiam/internal/service/tenant"
	tokensvc "github.com/Duke1616/eiam/internal/service/token"
	usersvc "github.com/Duke1616/eiam/internal/service/user"
	"github.com/Duke1616/eiam/internal/service/user/ldap"
	"github.com/Duke1616/eiam/internal/service/user/passkey"
	"github.com/Duke1616/eiam/pkg/contract/model"
	"github.com/Duke1616/eiam/pkg/contract/permission"
	"github.com/Duke1616/eiam/pkg/web/capability"
	pkgmiddleware "github.com/Duke1616/eiam/pkg/web/middleware"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/gotomicro/ego/core/elog"
)

type Handler struct {
	capability.IRegistry
	userSvc      usersvc.IUserService
	coordinator  usersvc.IAuthCoordinator
	lifecycleSvc usersvc.ILifecycleService
	tenantSvc    tenant.ITenantService
	ldapSvc      ldap.ILdapService
	idsSvc       idsource.IService
	passkeySvc   passkey.IPasskeyService
	permSvc      permsvc.IPermissionService
	tokenSvc     tokensvc.IPersonalTokenService
	logger       *elog.Component
}

func NewUserHandler(
	userSvc usersvc.IUserService,
	coordinator usersvc.IAuthCoordinator,
	lifecycleSvc usersvc.ILifecycleService,
	tenantSvc tenant.ITenantService,
	ldapSvc ldap.ILdapService,
	idsSvc idsource.IService,
	passkeySvc passkey.IPasskeyService,
	permSvc permsvc.IPermissionService,
	tokenSvc tokensvc.IPersonalTokenService,
) *Handler {
	return &Handler{
		IRegistry:    capability.NewRegistry("iam", "user", "用户管理"),
		userSvc:      userSvc,
		coordinator:  coordinator,
		lifecycleSvc: lifecycleSvc,
		tenantSvc:    tenantSvc,
		ldapSvc:      ldapSvc,
		idsSvc:       idsSvc,
		passkeySvc:   passkeySvc,
		permSvc:      permSvc,
		tokenSvc:     tokenSvc,
		logger:       elog.DefaultLogger,
	}
}

func (h *Handler) PublicRoutes(server *gin.Engine) {
	g := server.Group("/api/user")

	// 1. 常规公开路由 (免限流或低频跳转)
	g.GET("/oidc/render", ginx.W(h.OIDCAuthURL))
	g.GET("/oidc/callback", ginx.W(h.OIDCCallback))

	// 2. 敏感认证子路由组 (显式声明防撞库与爆破保护，默认每分钟限制最大登录尝试频次)
	auth := g.Group("", pkgmiddleware.LimitAuth())
	{
		auth.POST("/signup", ginx.B[SignupRequest](h.Signup))
		auth.POST("/ldap/login", ginx.B[LoginRequest](h.LoginLdap))
		auth.POST("/system/login", ginx.B[LoginRequest](h.LoginSystem))
		auth.POST("/bind/confirm", ginx.B[BindConfirmRequest](h.BindConfirm))
		auth.POST("/passkey/login/start", ginx.W(h.PasskeyLoginStart))
		auth.POST("/passkey/login/finish", ginx.W(h.PasskeyLoginFinish))
		auth.POST("/login/mfa/verify", ginx.B[MfaLoginVerifyRequest](h.LoginMFAVerify))
	}
}

func (h *Handler) IdentityRoutes(server *capability.RouteRegistry) {
	g := server.Group("/api/user")
	g.POST("/password/update", ginx.BS[UpdatePasswordRequest](h.UpdatePassword))
	g.GET("/profile", ginx.S(h.Profile),
		h.Define("个人信息", "profile").
			Scope(capability.ScopeTenant).NoSync().NoAudit().Route(),
	)
	g.POST("/logout", ginx.S(h.Logout),
		h.Define("退出登录", "logout").
			Scope(capability.ScopeTenant).NoSync().NoAudit().Route(),
	)

	// Passkey 个人自服务
	g.POST("/passkey/register/start", ginx.S(h.PasskeyRegisterStart))
	g.POST("/passkey/register/finish", ginx.S(h.PasskeyRegisterFinish))

	// MFA 二次验证
	g.GET("/mfa/totp/setup", ginx.S(h.MfaTotpSetup))
	g.POST("/mfa/totp/bind", ginx.BS[MfaTotpBindRequest](h.MfaTotpBind))
	g.POST("/mfa/disable", ginx.S(h.MfaDisable))

	// 用户绑定的第三方凭证
	g.GET("/identity/list", ginx.S(h.ListMyIdentities))

	// 租户内个人 API Token 自助管理（自动绑定当前登录用户与当前租户）
	g.POST("/tokens", ginx.BS[CreatePersonalTokenReq](h.CreatePersonalToken))
	g.GET("/tokens", ginx.S(h.ListPersonalTokens))
	g.POST("/tokens/status", ginx.BS[UpdatePersonalTokenStatusReq](h.UpdatePersonalTokenStatus))
	g.DELETE("/tokens/:id", ginx.S(h.DeletePersonalToken))
}

func (h *Handler) PrivateRoutes(server *capability.RouteGroup) {
	g := server.Group("/api/user")

	// 1. 基础用户能力与路由装载
	g.POST("/create", ginx.B[SignupRequest](h.Create),
		h.Define("创建用户", "add").Route(),
	)
	g.POST("/update", ginx.B[UpdateUserReq](h.Update),
		h.Define("修改用户", "edit").
			Needs(permission.User.Get).Route(),
	)
	g.DELETE("/delete/:id", ginx.W(h.Delete),
		h.Define("删除用户", "delete").Scope(capability.ScopeSystem).Route(),
	)
	g.POST("/batch_delete", ginx.B[BatchDeleteReq](h.BatchDelete),
		h.Define("批量删除用户", "batch_delete").Scope(capability.ScopeSystem).Route(),
	)
	g.POST("/disable", ginx.B[DisableUserReq](h.Disable),
		h.Define("停用用户", "disable").Scope(capability.ScopeSystem).Route(),
	)
	g.POST("/enable", ginx.B[EnableUserReq](h.Enable),
		h.Define("启用用户", "enable").Scope(capability.ScopeSystem).Route(),
	)
	g.GET("/linkage", ginx.W(h.Linkage),
		h.Define("停用联动预览", "linkage").Scope(capability.ScopeSystem).Route(),
	)

	// 列表与详情属于不同细粒度权限：view 为列表权限，get 为单体详情权限
	g.POST("/list", ginx.B[ListUserRequest](h.List),
		h.Define("用户列表", "view").Route(),
	)
	g.GET("/detail", ginx.W(h.Detail),
		h.Define("用户详情", "get").Route(),
	)

	// 2. LDAP 目录管理能力 (作为用户领域的子功能命名空间派生，分组自动级联拼接为 "用户管理/LDAP管理")
	ldapManager := h.Sub("ldap", "LDAP管理")
	g.POST("/ldap/search", ginx.B[SearchLdapUser](h.SearchLdapUser),
		ldapManager.Define("搜索 LDAP", "search").Route(),
	)
	g.POST("/ldap/sync", ginx.B[SyncLdapUserReq](h.SyncLdapUser),
		ldapManager.Define("同步 LDAP", "sync").Route(),
	)
	g.POST("/ldap/refresh_cache", ginx.W(h.LdapRefreshCache),
		ldapManager.Define("刷新 LDAP 缓存", "refresh").Route(),
	)

	// 3. 外部身份治理
	g.POST("/identity/manage", ginx.B[ManageIdentitiesRequest](h.ManageIdentities),
		h.Define("治理外部身份", "manage_identity").Route(),
	)
	g.POST("/identity/unbind", ginx.B[UnbindIdentityRequest](h.UnbindIdentity),
		h.Define("解绑外部身份", "unbind_identity").Route(),
	)

	// 4. 跨业务领域：角色关联用户 (直接使用纯契约 model.Role)
	g.POST("/list/attached/role", ginx.B[ListRoleUsersRequest](h.ListAttachedRole),
		h.For(model.Role).Define("角色关联用户列表", "view_role_members").Route(),
	)
}
