package permission

import (
	"context"
	"strconv"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/pkg/middleware"
	permissionsvc "github.com/Duke1616/eiam/internal/service/permission"
	tokensvc "github.com/Duke1616/eiam/internal/service/token"
	permcontract "github.com/Duke1616/eiam/pkg/contract/permission"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/Duke1616/eiam/pkg/sessionx"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
	"github.com/samber/lo"
)

// IOidcTokenVerifier 校验由 EIAM 颁发的 OIDC AccessToken，用于跨域名/跨 IP 场景下的远程鉴权。
type IOidcTokenVerifier interface {
	// VerifyAccessToken 验签并确认 OIDC 访问令牌仍有效。
	VerifyAccessToken(ctx context.Context, tokenString string) (domain.IDTokenClaims, error)
}

// HandlerOption 配置权限 Handler 的可选扩展依赖
type HandlerOption func(*Handler)

// WithOidcTokenVerifier 注入 OIDC AccessToken 校验器，使跨站第三方应用可通过 Authorization: Bearer 透传身份。
func WithOidcTokenVerifier(verifier IOidcTokenVerifier) HandlerOption {
	return func(h *Handler) {
		h.oidcVerifier = verifier
	}
}

type Handler struct {
	capability.IRegistry
	svc          permissionsvc.IPermissionService
	tokenSvc     tokensvc.IPersonalTokenService
	matcher      middleware.IAuditMatcher
	oidcVerifier IOidcTokenVerifier
}

func NewHandler(svc permissionsvc.IPermissionService, tokenSvc tokensvc.IPersonalTokenService, matcher middleware.IAuditMatcher, opts ...HandlerOption) *Handler {
	h := &Handler{
		svc:       svc,
		tokenSvc:  tokenSvc,
		matcher:   matcher,
		IRegistry: capability.NewRegistry("iam", "permission", "权限管理"),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

func (h *Handler) PublicRoutes(server gin.IRouter) {
	g := server.Group("/api/permission")
	// 鉴权接口本身需要公开，因为 SDK 内部会带上 Token 并在逻辑内自行校验
	g.POST("/check_login", ginx.W(h.CheckLogin))
	g.POST("/check_policy", ginx.B[CheckPolicyReq](h.CheckPolicy))
}

func (h *Handler) IdentityRoutes(server *capability.RouteGroup) {
	g := server.Group("/api/permission")
	// 核心业务：查询当前用户的权限资产、用于前端渲染菜单
	g.GET("/menus", ginx.S(h.GetAuthorizedMenus))
}

func (h *Handler) PrivateRoutes(server *capability.PrivateGroup) {
	g := server.Group("/api/permission")

	g.GET("/manifest",
		g.Define("权限资产清单", "manifest").Needs(permcontract.Permission.MenusByUrns),
		ginx.W(h.GetPermissionManifest),
	)
	g.POST("/authorizations",
		g.Define("授权治理列表", "view_authorizations"),
		ginx.B[AuthorizationQueryReq](h.ListAuthorizations),
	)
	g.POST("/subjects/search",
		g.Define("搜索授权主体", "search_subjects"),
		ginx.B[SearchSubjectsReq](h.SearchSubjects),
	)
	g.POST("/menus/by_urns",
		g.Define("批量根据 URN 查询菜单详情", "menus_by_urns").NoSync(),
		ginx.B[QueryMenusByURNsReq](h.ListMenusByURNs),
	)
}

func (h *Handler) GetPermissionManifest(ctx *ginx.Context) (ginx.Result, error) {
	// 1. 获取领域层归一化 Manifest 数据
	reg, err := h.svc.GetPermissionManifest(ctx.Request.Context())
	if err != nil {
		return ginx.Result{Msg: "获取权限清单失败"}, err
	}

	// 2. 映射为 Web VO
	return ginx.Result{
		Data: Manifest{
			Actions: h.toActionVOs(reg.Permissions),
			Services: lo.Map(reg.Services, func(src domain.ServiceNode, _ int) ServicePermissionEntry {
				return ServicePermissionEntry{
					Code:     src.Code,
					Name:     src.Name,
					Category: src.Category,
					Entries:  h.toEntryVOs(src.Groups),
				}
			}),
		},
	}, nil
}

func (h *Handler) toEntryVOs(nodes []domain.GroupNode) []Entry {
	if len(nodes) == 0 {
		return nil
	}
	return lo.Map(nodes, func(g domain.GroupNode, _ int) Entry {
		return Entry{
			Name:     g.Name,
			Actions:  g.Actions,
			Children: h.toEntryVOs(g.Children),
		}
	})
}

func (h *Handler) toActionVOs(perms []domain.Permission) []Permission {
	return lo.Map(perms, func(p domain.Permission, _ int) Permission {
		return Permission{
			ID:                 p.ID,
			Service:            p.Service,
			Group:              p.Group,
			Code:               p.Code,
			Name:               p.Name,
			HasMenu:            p.HasMenu,
			MenuURNs:           p.MenuURNs,
			AccessScopePresets: p.AccessScopePresets,
		}
	})
}

// CheckLogin 实现 SDK 的登录状态校验
func (h *Handler) CheckLogin(ctx *ginx.Context) (ginx.Result, error) {
	_, claims, err := h.ctxWithAuth(ctx)
	if err != nil {
		return ErrUnauthenticated, err
	}

	return ginx.Result{
		Code: 0,
		Data: map[string]any{
			"uid":       claims.Uid,
			"tenant_id": claims.Data["tenant_id"],
			"username":  claims.Data["username"],
		},
	}, nil
}

// CheckPolicy 实现 SDK 的全链路权限判定决策
func (h *Handler) CheckPolicy(ctx *ginx.Context, req CheckPolicyReq) (ginx.Result, error) {
	newCtx, claims, err := h.ctxWithAuth(ctx)
	if err != nil {
		if req.IncludeIdentity {
			return ErrUnauthenticated, ginx.ErrUnauthorized
		}
		return ErrUnauthenticated, err
	}

	username := claims.Data["username"]

	decision, err := h.svc.CheckAPIDecision(newCtx, username, req.Service, req.Method, req.Path)
	if err != nil {
		return ginx.Result{
			Code: 0,
			Data: CheckPolicyResp{
				Decision: AuthorizeResult{ReasonCode: pbac.ReasonEvaluationError, Reason: "authorization evaluation failed"},
				Audit:    false,
			},
		}, nil
	}

	response := CheckPolicyResp{
		Decision: decision,
		Audit:    h.matcher.ShouldAuditMethod(req.Method) && !h.matcher.IsIgnoredPath(req.Path),
	}
	if req.IncludeIdentity && decision.Allowed {
		response.Identity = &VerifiedIdentity{
			UID:      claims.Uid,
			TenantID: claims.Data["tenant_id"],
			Username: username,
		}
	}
	return ginx.Result{Data: response}, nil
}

// ctxWithAuth 辅助方法：识别专用标头 X-Eiam-Token 个人 API Token 或回退至用户 Session 双模认证
func (h *Handler) ctxWithAuth(ctx *ginx.Context) (context.Context, session.Claims, error) {
	reqCtx := ctx.Request.Context()

	// 1. 仅从专用标头 X-Eiam-Token 识别个人 API Token，彻底隔离 Cookie / Authorization 双模会话
	if rawToken := extractPersonalToken(ctx); domain.IsPersonalToken(rawToken) && h.tokenSvc != nil {
		pt, err := h.tokenSvc.Verify(reqCtx, rawToken)
		if err != nil {
			return nil, session.Claims{}, err
		}
		reqCtx = ctxutil.WithUserInfo(reqCtx, pt.UserID, pt.TenantID, pt.Username)
		claims := session.Claims{
			Uid: pt.UserID,
			Data: map[string]string{
				"tenant_id": strconv.FormatInt(pt.TenantID, 10),
				"username":  pt.Username,
			},
		}
		return reqCtx, claims, nil
	}

	// 2. 尝试识别 EIAM 颁发的 OIDC AccessToken（跨域名/跨 IP 第三方接入场景）
	if bearer := extractBearerToken(ctx.GetHeader("Authorization")); bearer != "" && h.oidcVerifier != nil {
		if idClaims, oidcErr := h.oidcVerifier.VerifyAccessToken(reqCtx, bearer); oidcErr == nil {
			uid, parseErr := strconv.ParseInt(idClaims.Subject, 10, 64)
			if !idClaims.ClientCredentials && parseErr == nil && uid > 0 {
				username := lo.CoalesceOrEmpty(idClaims.PreferredUsername, idClaims.Nickname)
				reqCtx = ctxutil.WithUserInfo(reqCtx, uid, idClaims.TenantID, username)
				claims := session.Claims{
					Uid: uid,
					Data: map[string]string{
						"tenant_id": strconv.FormatInt(idClaims.TenantID, 10),
						"username":  username,
					},
				}
				return reqCtx, claims, nil
			}
		}
	}

	// 3. 回退至标准用户交互会话 (Cookie / ginx session JWT)
	sess, err := session.Get(ctx)
	if err != nil {
		return nil, session.Claims{}, err
	}

	if !sessionx.IsAlive(reqCtx, sess) {
		return nil, session.Claims{}, errs.ErrSessionInactive
	}

	claims := sess.Claims()
	if ctxutil.GetTenantID(reqCtx) == 0 {
		tid, _ := claims.Get("tenant_id").AsInt64()
		reqCtx = ctxutil.WithUserAndTenant(reqCtx, claims.Uid, tid)
	}
	return reqCtx, claims, nil
}

func extractPersonalToken(ctx *ginx.Context) string {
	return extractBearerToken(ctx.GetHeader("X-Eiam-Token"))
}

func extractBearerToken(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" {
		return ""
	}
	if len(val) > 7 && strings.EqualFold(val[:7], "Bearer ") {
		val = strings.TrimSpace(val[7:])
	}
	return val
}

func (h *Handler) GetAuthorizedMenus(ctx *ginx.Context, sess session.Session) (ginx.Result, error) {
	username, ok := sess.Claims().Data["username"]
	if !ok {
		return ErrUnauthenticated, nil
	}

	platform, _ := ctx.Query("platform").AsString()
	menus, err := h.svc.GetAuthorizedMenusByPlatform(ctx.Request.Context(), username, platform)
	if err != nil {
		return ErrAuthMenuFailed, err
	}

	return ginx.Result{Data: h.toMenuVOs(menus)}, nil
}

func (h *Handler) ListMenusByURNs(ctx *ginx.Context, req QueryMenusByURNsReq) (ginx.Result, error) {
	menus, err := h.svc.GetMenusByURNs(ctx.Request.Context(), req.URNs)
	if err != nil {
		return ginx.Result{Msg: "根据 URN 查询菜单信息失败"}, err
	}

	menuTree := make(domain.MenuTree, 0, len(menus))
	for i := range menus {
		menuTree = append(menuTree, &menus[i])
	}

	return ginx.Result{Data: h.toMenuVOs(menuTree)}, nil
}

func (h *Handler) toMenuVOs(menus domain.MenuTree) []Menu {
	// ... (代码逻辑保持不变)
	return lo.Map(menus, func(m *domain.Menu, _ int) Menu {
		return Menu{
			ID:        m.ID,
			ParentID:  m.ParentID,
			Name:      m.Name,
			Path:      m.Path,
			Component: m.Component,
			Redirect:  m.Redirect,
			Meta: Meta{
				Title:       m.Meta.Title,
				Icon:        m.Meta.Icon,
				IsHidden:    m.Meta.IsHidden,
				IsKeepAlive: m.Meta.IsKeepAlive,
				IsAffix:     m.Meta.IsAffix,
				Platforms:   m.Meta.Platforms,
			},
			Children: h.toMenuVOs(m.Children),
		}
	})
}

func (h *Handler) ListAuthorizations(ctx *ginx.Context, req AuthorizationQueryReq) (ginx.Result, error) {
	// 1. 设置默认分页
	if req.Limit <= 0 {
		req.Limit = 10
	}

	// 2. 调用 Service 获取数据
	auths, total, err := h.svc.ListAuthorizations(ctx.Request.Context(), domain.AuthorizationQuery{
		Offset:  req.Offset,
		Limit:   req.Limit,
		Keyword: req.Keyword,
		SubType: domain.AuthorizationSubType(req.SubType),
		ObjType: domain.AuthorizationObjType(req.ObjType),
	})
	if err != nil {
		return ginx.Result{Msg: "获取授权列表失败"}, err
	}

	// 3. 映射为 Web VO
	return ginx.Result{
		Data: AuthorizationResp{
			Total: total,
			Authorizations: lo.Map(auths, func(src domain.Authorization, _ int) Authorization {
				return Authorization{
					ID:          src.ID,
					Subject:     src.Subject.ID,
					Target:      src.Target.ID,
					SubType:     src.Subject.Type,
					ObjType:     src.Target.Type,
					SubjectName: src.SubjectName,
					TargetName:  src.TargetName,
					Note:        src.Note,
					Scope:       src.Scope,
					Ctime:       src.Ctime,
				}
			}),
		},
	}, nil
}

func (h *Handler) SearchSubjects(ctx *ginx.Context, req SearchSubjectsReq) (ginx.Result, error) {
	subjects, total, err := h.svc.SearchSubjects(ctx.Request.Context(), req.Keyword, req.SubType, req.Offset, req.Limit)
	if err != nil {
		return ginx.Result{Msg: "搜索主体失败"}, err
	}

	return ginx.Result{
		Data: SearchSubjectsResp{
			Total: total,
			Subjects: lo.Map(subjects, func(src domain.Subject, _ int) Subject {
				return Subject{
					Type: src.Type,
					Id:   src.ID,
					Name: src.Name,
					Desc: src.Desc,
				}
			}),
		},
	}, nil
}
