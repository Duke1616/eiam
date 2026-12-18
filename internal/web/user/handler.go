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

func (h *Handler) PublicRoutes(server gin.IRouter) {
	g := server.Group("/api/user")

	// 1. 常规公开路由 (免限流或低频跳转)
	g.GET("/oidc/render", ginx.W(h.OIDCAuthURL))
	g.GET("/oidc/callback", ginx.W(h.OIDCCallback))

	// 2. 敏感认证子路由组 (防撞库与爆破保护)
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

func (h *Handler) IdentityRoutes(server *capability.RouteGroup) {
	g := server.Group("/api/user")
	g.POST("/password/update", ginx.BS[UpdatePasswordRequest](h.UpdatePassword))
	g.GET("/profile", ginx.S(h.Profile),
		h.Define("个人信息", "profile").Scope(capability.ScopeTenant).NoSync().NoAudit().Route(),
	)
	g.POST("/logout", ginx.S(h.Logout),
		h.Define("退出登录", "logout").Scope(capability.ScopeTenant).NoSync().NoAudit().Route(),
	)
	g.POST("/passkey/register/start", ginx.S(h.PasskeyRegisterStart))
	g.POST("/passkey/register/finish", ginx.S(h.PasskeyRegisterFinish))
	g.GET("/mfa/totp/setup", ginx.S(h.MfaTotpSetup))
	g.POST("/mfa/totp/bind", ginx.BS[MfaTotpBindRequest](h.MfaTotpBind))
	g.POST("/mfa/disable", ginx.S(h.MfaDisable))
	g.GET("/identity/list", ginx.S(h.ListMyIdentities))
	g.POST("/tokens", ginx.BS[CreatePersonalTokenReq](h.CreatePersonalToken))
	g.GET("/tokens", ginx.S(h.ListPersonalTokens))
	g.POST("/tokens/status", ginx.BS[UpdatePersonalTokenStatusReq](h.UpdatePersonalTokenStatus))
	g.DELETE("/tokens/:id", ginx.S(h.DeletePersonalToken))
}

func (h *Handler) PrivateRoutes(server *capability.PrivateGroup) {
	g := server.Group("/api/user")

	g.POST("/create", g.Define("创建用户", "add"), ginx.B[SignupRequest](h.Create))
	g.POST("/update",
		g.Define("修改用户", "edit").Needs(permission.User.Get),
		ginx.B[UpdateUserReq](h.Update),
	)
	g.DELETE("/delete/:id",
		g.Define("删除用户", "delete").Scope(capability.ScopeSystem),
		ginx.W(h.Delete),
	)
	g.POST("/batch_delete",
		g.Define("批量删除用户", "batch_delete").Scope(capability.ScopeSystem),
		ginx.B[BatchDeleteReq](h.BatchDelete),
	)
	g.POST("/disable",
		g.Define("停用用户", "disable").Scope(capability.ScopeSystem),
		ginx.B[DisableUserReq](h.Disable),
	)
	g.POST("/enable",
		g.Define("启用用户", "enable").Scope(capability.ScopeSystem),
		ginx.B[EnableUserReq](h.Enable),
	)
	g.GET("/linkage",
		g.Define("停用联动预览", "linkage").Scope(capability.ScopeSystem),
		ginx.W(h.Linkage),
	)
	// 列表与详情属于不同细粒度权限：view 为列表权限，get 为单体详情权限
	g.POST("/list", g.Define("用户列表", "view"), ginx.B[ListUserRequest](h.List))
	g.GET("/detail", g.Define("用户详情", "get"), ginx.W(h.Detail))

	// LDAP 目录管理能力 (自动级联分组为 "用户管理/LDAP管理")
	ldapMgr := g.Sub("ldap", "LDAP管理")
	ldapMgr.POST("/ldap/search", ldapMgr.Define("搜索 LDAP", "search"), ginx.B[SearchLdapUser](h.SearchLdapUser))
	ldapMgr.POST("/ldap/sync", ldapMgr.Define("同步 LDAP", "sync"), ginx.B[SyncLdapUserReq](h.SyncLdapUser))
	ldapMgr.POST("/ldap/refresh_cache", ldapMgr.Define("刷新 LDAP 缓存", "refresh"), ginx.W(h.LdapRefreshCache))

	// 外部身份治理
	g.POST("/identity/manage",
		g.Define("治理外部身份", "manage_identity"),
		ginx.B[ManageIdentitiesRequest](h.ManageIdentities),
	)
	g.POST("/identity/unbind",
		g.Define("解绑外部身份", "unbind_identity"),
		ginx.B[UnbindIdentityRequest](h.UnbindIdentity),
	)

	// 跨业务领域：角色关联用户
	g.POST("/list/attached/role",
		g.For(model.Role).Define("角色关联用户列表", "view_role_members"),
		ginx.B[ListRoleUsersRequest](h.ListAttachedRole),
	)
}
