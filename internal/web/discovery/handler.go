package discovery

import (
	"net/http"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/service/discovery"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/gotomicro/ego/core/elog"
	"github.com/samber/lo"
	"github.com/spf13/viper"
)

const ctxAuthorizedServiceKey = "_discovery_authorized_service"

type Handler struct {
	capability.IRegistry
	svc      discovery.IDiscoveryService
	tokenSvc discovery.ITokenService
	resSvc   resource.IResourceService
	logger   *elog.Component
}

func NewHandler(svc discovery.IDiscoveryService, tokenSvc discovery.ITokenService, resSvc resource.IResourceService) *Handler {
	return &Handler{
		IRegistry: capability.NewRegistry("iam", "service", "服务接入管理"),
		svc:       svc,
		tokenSvc:  tokenSvc,
		resSvc:    resSvc,
		logger:    elog.DefaultLogger.With(elog.FieldComponent("discovery-handler")),
	}
}

// AuthMiddleware 微服务资产上报鉴权中间件：
// 1. 若 discovery.auth_enabled 为 false (默认)，零配置直接放行；
// 1. 若请求携带 Authorization: Bearer <eiam_sct_...> 则始终校验并记录授权服务名；
// 2. 若开启 discovery.auth_enabled，则强制要求携带有效令牌；否则交由 Sync 按服务分类（内置/外部）细粒度拦截。
func (h *Handler) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			if viper.GetBool("discovery.auth_enabled") {
				c.AbortWithStatusJSON(http.StatusUnauthorized, ErrInvalidToken)
				return
			}
			c.Next()
			return
		}

		token := strings.TrimPrefix(authHeader, "Bearer ")
		if token == authHeader || strings.TrimSpace(token) == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, ErrInvalidToken)
			return
		}

		serviceName, err := h.tokenSvc.VerifyToken(c.Request.Context(), strings.TrimSpace(token))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, ErrInvalidToken)
			return
		}

		c.Set(ctxAuthorizedServiceKey, serviceName)
		c.Next()
	}
}

func (h *Handler) PublicRoutes(server *gin.Engine) {
	g := server.Group("/api/v1/discovery")
	g.Use(h.AuthMiddleware())

	// 接收资产同步请求 (支持 HTTP 代理模式)
	g.POST("/sync", ginx.B[capability.SyncRequest](h.Sync))
}

func (h *Handler) PrivateRoutes(server *capability.RouteGroup) {
	g := server.Group("/api/service")
	g.POST("/list", ginx.B[ListServicesReq](h.ListServices),
		h.Define("服务目录列表", "view").Route(),
	)
	g.POST("/create", ginx.B[RegisterExternalServiceReq](h.RegisterExternalService),
		h.Define("注册外部服务", "add").Route(),
	)
	g.POST("/update", ginx.B[UpdateExternalServiceReq](h.UpdateExternalService),
		h.Define("更新外部服务", "edit").Route(),
	)
	g.DELETE("/delete/:code", ginx.W(h.DeleteExternalService),
		h.Define("删除外部服务", "delete").Route(),
	)
	g.POST("/token", ginx.B[GenerateTokenReq](h.GenerateToken),
		h.Define("签发服务令牌", "generate_token").Route(),
	)
}

type ListServicesReq struct {
	Category string `json:"category"`
}

type RegisterExternalServiceReq struct {
	Code        string `json:"code" binding:"required"`
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
	IssueToken  bool   `json:"issue_token"`
}

type UpdateExternalServiceReq struct {
	Code        string `json:"code" binding:"required"`
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
}

type GenerateTokenReq struct {
	Service string `json:"service" binding:"required"`
}

// ListServices 查询已注册的服务目录，支持按 category (platform / external) 过滤
func (h *Handler) ListServices(ctx *ginx.Context, req ListServicesReq) (ginx.Result, error) {
	services, err := h.resSvc.ListServices(ctx.Request.Context())
	if err != nil {
		return ErrListServicesFailed, err
	}

	category := strings.TrimSpace(req.Category)
	if category != "" {
		services = lo.Filter(services, func(s domain.Service, _ int) bool {
			return s.Category == category
		})
	}

	return ginx.Result{Data: services}, nil
}

// RegisterExternalService 注册外部接入服务，可选同步签发专属通信令牌
func (h *Handler) RegisterExternalService(ctx *ginx.Context, req RegisterExternalServiceReq) (ginx.Result, error) {
	svc, err := h.resSvc.RegisterExternalService(ctx.Request.Context(), domain.Service{
		Code:        req.Code,
		Name:        req.Name,
		Description: req.Description,
	})
	if err != nil {
		return ErrRegisterServiceFailed, err
	}

	resp := gin.H{
		"service": svc,
	}
	if req.IssueToken {
		token, err := h.tokenSvc.GenerateToken(ctx.Request.Context(), svc.Code)
		if err != nil {
			return ErrGenerateTokenFailed, err
		}
		resp["token"] = token
	}

	return ginx.Result{
		Msg:  "外部服务注册成功",
		Data: resp,
	}, nil
}

// UpdateExternalService 更新外部接入服务元数据
func (h *Handler) UpdateExternalService(ctx *ginx.Context, req UpdateExternalServiceReq) (ginx.Result, error) {
	err := h.resSvc.UpdateExternalService(ctx.Request.Context(), domain.Service{
		Code:        req.Code,
		Name:        req.Name,
		Description: req.Description,
	})
	if err != nil {
		return ErrUpdateServiceFailed, err
	}
	return ginx.Result{Msg: "外部服务更新成功"}, nil
}

// DeleteExternalService 删除外部接入服务
func (h *Handler) DeleteExternalService(ctx *ginx.Context) (ginx.Result, error) {
	codeVal, _ := ctx.Param("code").AsString()
	code := strings.TrimSpace(codeVal)
	if code == "" {
		return ErrInvalidService, nil
	}
	if err := h.resSvc.DeleteExternalService(ctx.Request.Context(), code); err != nil {
		return ErrDeleteServiceFailed, err
	}
	_ = h.svc.InvalidateServiceCache(ctx.Request.Context(), code)
	return ginx.Result{Msg: "外部服务删除成功"}, nil
}

// GenerateToken 为已注册服务签发资产自发现专属令牌
func (h *Handler) GenerateToken(ctx *ginx.Context, req GenerateTokenReq) (ginx.Result, error) {
	token, err := h.tokenSvc.GenerateToken(ctx.Request.Context(), req.Service)
	if err != nil {
		return ErrGenerateTokenFailed, err
	}
	return ginx.Result{
		Msg:  "服务令牌签发成功",
		Data: gin.H{"token": token},
	}, nil
}

// Sync 接收微服务资产上报并转交给 IDiscoveryService 处理
func (h *Handler) Sync(ctx *ginx.Context, req capability.SyncRequest) (ginx.Result, error) {
	if req.Service == "" {
		return ErrInvalidService, nil
	}

	// 外部服务准入守卫：未登记的服务禁止直接同步；外部接入服务必须携带匹配的 discovery_token。
	authorizedService, hasToken := ctx.Get(ctxAuthorizedServiceKey)
	expectedService, _ := authorizedService.(string)
	if hasToken && expectedService != "" && expectedService != req.Service {
		return ErrServiceMismatch, nil
	}
	if h.resSvc != nil {
		svcMeta, err := h.resSvc.GetServiceByCode(ctx.Request.Context(), req.Service)
		if err != nil {
			return ginx.Result{Code: 400, Msg: "服务未在 EIAM 注册，请先在「服务接入」登记后再上报"}, nil
		}
		if svcMeta.Category == domain.ServiceCategoryExternal && (!hasToken || expectedService != req.Service) {
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, ErrInvalidToken)
			return ginx.Result{}, nil
		}
	}

	currentHash := req.Hash()

	// 委托给 Service 层执行分布式比对与并发互斥对账
	isNew, err := h.svc.Sync(ctx.Request.Context(), req)
	if err != nil {
		return ErrSyncFailed, err
	}

	// 声明式三元判断提示文案
	msg := lo.Ternary(isNew, "资产同步指令已接收", "资产未变更，已就绪")

	return ginx.Result{
		Msg: msg,
		Data: gin.H{
			"hash":   currentHash,
			"synced": true,
		},
	}, nil
}
