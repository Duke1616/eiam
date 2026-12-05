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
// 2. 若开启认证，严格校验统一专属令牌 (eiam_sct_...)。
func (h *Handler) AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !viper.GetBool("discovery.auth_enabled") {
			c.Next()
			return
		}

		authHeader := c.GetHeader("Authorization")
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

	// 强服务归属防越权校验：若当前请求是由专属 Token 认证通过的，必须匹配其绑定的微服务标识
	if authorizedService, exists := ctx.Get(ctxAuthorizedServiceKey); exists {
		if expectedService, ok := authorizedService.(string); ok && expectedService != "" {
			if expectedService != req.Service {
				return ErrServiceMismatch, nil
			}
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
