package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	permsvc "github.com/Duke1616/eiam/internal/service/permission"
	policysvc "github.com/Duke1616/eiam/internal/service/policy"
	usersvc "github.com/Duke1616/eiam/internal/service/user"
	"github.com/Duke1616/eiam/pkg/contract/model"
	"github.com/Duke1616/eiam/pkg/contract/permission"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/samber/lo"
)

type Handler struct {
	capability.IRegistry
	svc     policysvc.IPolicyService
	userSvc usersvc.IUserService
	permSvc permsvc.IPermissionService
}

func NewHandler(svc policysvc.IPolicyService, userSvc usersvc.IUserService, permSvc permsvc.IPermissionService) *Handler {
	return &Handler{
		IRegistry: capability.NewRegistry("iam", "policy", "策略管理"),
		svc:       svc,
		userSvc:   userSvc,
		permSvc:   permSvc,
	}
}

func (h *Handler) PublicRoutes(server *gin.Engine) {
	// 策略管理暂无公开接口
}

func (h *Handler) PrivateRoutes(server *capability.RouteGroup) {
	g := server.Group("/api/policy")

	g.POST("/create", ginx.B[CreatePolicyReq](h.CreatePolicy),
		h.Define("创建策略", "add").
			Needs(permission.Permission.Manifest).Route(),
	)
	g.POST("/update", ginx.B[UpdatePolicyReq](h.UpdatePolicy),
		h.Define("修改策略", "edit").
			Needs(permission.Permission.Manifest, permission.Policy.Get).Route(),
	)

	// 策略列表与详情属于不同细粒度权限
	viewPolicy := h.Define("策略列表", "view")
	g.POST("/list", ginx.B[ListPolicyReq](h.ListPolicies),
		viewPolicy.Route(),
	)
	g.GET("/detail/:code", ginx.W(h.GetPolicyDetail),
		h.Define("策略详情", "get").Route(),
	)

	// 策略解绑与批量绑定
	g.POST("/detach", ginx.B[AttachPolicyReq](h.DetachPolicy),
		h.Define("解绑策略", "detach").Route(),
	)
	g.POST("/batch-attach", ginx.B[BatchAttachPolicyReq](h.BatchAttachPolicy),
		h.Define("批量绑定策略", "batch_attach").
			Needs(permission.Policy.View, permission.Permission.SearchSubjects).Route(),
	)
	g.POST("/batch-detach", ginx.B[BatchDetachPolicyReq](h.BatchDetachPolicy),
		h.Define("批量解绑策略", "batch_detach").Route(),
	)

	// 删除策略
	g.DELETE("/delete/:code", ginx.W(h.DeletePolicy),
		h.Define("删除策略", "delete").Route(),
	)
	g.POST("/batch-delete", ginx.B[BatchDeletePolicyReq](h.BatchDeletePolicies),
		h.Define("批量删除策略", "batch_delete").Route(),
	)

	// 查询特定用户的关联策略 (直接使用纯契约 model.User)
	g.POST("/list/attached/user", ginx.B[ListUserPoliciesReq](h.GetPoliciesByUserId),
		h.For(model.User).Define("查询用户策略", "view_user_policies").Route(),
	)

	// 查询特定角色的关联策略 (直接使用纯契约 model.Role)
	g.POST("/list/attached/role", ginx.B[ListRolePoliciesReq](h.GetPoliciesByRoleCode),
		h.For(model.Role).Define("查询角色策略", "view_role_policies").Route(),
	)

	// 查询特定用户组的关联策略
	g.POST("/list/attached/group", ginx.B[ListGroupPoliciesReq](h.GetPoliciesByGroupCode),
		viewPolicy.
			Route(capability.WithName("查询用户组策略")),
	)
}

func (h *Handler) GetPoliciesByUserId(ctx *ginx.Context, req ListUserPoliciesReq) (ginx.Result, error) {
	id := req.UserID
	if id == 0 {
		return ErrInvalidUserId, nil
	}

	// 设置默认分页
	if req.Limit <= 0 {
		req.Limit = 10
	}

	// 1. 获取用户信息，拿到 username
	u, err := h.userSvc.GetById(ctx.Request.Context(), id)
	if err != nil {
		return ErrGetUserFailed, err
	}

	// 2. 分页获取该用户关联的策略
	ps, total, err := h.svc.ListAttachedPolicies(ctx.Request.Context(), domain.SubjectTypeUser, u.Username, req.Offset, req.Limit, req.Keyword, domain.PolicyType(req.Type))
	if err != nil {
		return ErrGetAttachedFailed, err
	}

	return ginx.Result{
		Data: ListPolicyRes{
			Total: total,
			Policies: lo.Map(ps, func(src domain.Policy, _ int) Policy {
				return h.toVO(src)
			}),
		},
	}, nil
}

func (h *Handler) GetPoliciesByRoleCode(ctx *ginx.Context, req ListRolePoliciesReq) (ginx.Result, error) {
	if req.RoleCode == "" {
		return ErrInvalidRoleCode, nil
	}

	// 设置默认分页
	if req.Limit <= 0 {
		req.Limit = 10
	}

	// 分页获取该角色关联的策略
	ps, total, err := h.svc.ListAttachedPolicies(ctx.Request.Context(), domain.SubjectTypeRole, req.RoleCode, req.Offset, req.Limit, req.Keyword, domain.PolicyType(req.Type))
	if err != nil {
		return ErrGetAttachedFailed, err
	}

	return ginx.Result{
		Data: ListPolicyRes{
			Total: total,
			Policies: lo.Map(ps, func(src domain.Policy, _ int) Policy {
				return h.toVO(src)
			}),
		},
	}, nil
}

func (h *Handler) GetPoliciesByGroupCode(ctx *ginx.Context, req ListGroupPoliciesReq) (ginx.Result, error) {
	if req.GroupCode == "" {
		return ErrInvalidGroupCode, nil
	}

	// 设置默认分页
	if req.Limit <= 0 {
		req.Limit = 10
	}

	ps, total, err := h.svc.ListAttachedPolicies(ctx.Request.Context(), domain.SubjectTypeGroup, req.GroupCode, req.Offset, req.Limit, req.Keyword, domain.PolicyType(req.Type))
	if err != nil {
		return ErrGetAttachedFailed, err
	}

	return ginx.Result{
		Data: ListPolicyRes{
			Total: total,
			Policies: lo.Map(ps, func(src domain.Policy, _ int) Policy {
				return h.toVO(src)
			}),
		},
	}, nil
}

func (h *Handler) CreatePolicy(ctx *ginx.Context, req CreatePolicyReq) (ginx.Result, error) {
	_, err := h.svc.CreatePolicy(ctx.Request.Context(), domain.Policy{
		Name: req.Name,
		Code: req.Code,
		Desc: req.Desc,
		Type: domain.PolicyType(req.Type),
		Statement: lo.Map(req.Statement, func(s Statement, _ int) domain.Statement {
			return h.toStatementDomain(s)
		}),
	})
	if err != nil {
		if errors.Is(err, errs.ErrDuplicatePolicyCode) {
			return ErrDuplicatePolicyCode, err
		}
		return ErrCreatePolicyFailed, err
	}
	return ginx.Result{Msg: "创建成功"}, nil
}

func (h *Handler) UpdatePolicy(ctx *ginx.Context, req UpdatePolicyReq) (ginx.Result, error) {
	err := h.svc.UpdatePolicy(ctx.Request.Context(), domain.Policy{
		Name: req.Name,
		Code: req.Code,
		Desc: req.Desc,
		Statement: lo.Map(req.Statement, func(s Statement, _ int) domain.Statement {
			return h.toStatementDomain(s)
		}),
	})
	if err != nil {
		return ErrUpdatePolicyFailed, err
	}
	return ginx.Result{Msg: "更新成功"}, nil
}

func (h *Handler) ListPolicies(ctx *ginx.Context, req ListPolicyReq) (ginx.Result, error) {
	ps, total, err := h.svc.SearchPolicies(ctx.Request.Context(), req.Offset, req.Limit, req.Keyword, domain.PolicyType(req.Type))
	if err != nil {
		return ErrListPolicyFailed, err
	}

	return ginx.Result{
		Data: ListPolicyRes{
			Total: total,
			Policies: lo.Map(ps, func(src domain.Policy, _ int) Policy {
				return h.toVO(src)
			}),
		},
	}, nil
}

func (h *Handler) AttachPolicy(ctx *ginx.Context, req AttachPolicyReq) (ginx.Result, error) {
	err := h.svc.Attach(ctx.Request.Context(), req.SubType, req.SubCode, req.PolicyCode)
	if err != nil {
		return ErrAttachPolicyFailed, err
	}
	return ginx.Result{Msg: "绑定成功"}, nil
}

func (h *Handler) DetachPolicy(ctx *ginx.Context, req AttachPolicyReq) (ginx.Result, error) {
	err := h.svc.Detach(ctx.Request.Context(), req.SubType, req.SubCode, req.PolicyCode)
	if err != nil {
		return ErrDetachPolicyFailed, err
	}
	return ginx.Result{Msg: "解绑成功"}, nil
}

func (h *Handler) BatchAttachPolicy(ctx *ginx.Context, req BatchAttachPolicyReq) (ginx.Result, error) {
	subjects := lo.Map(req.Subjects, func(src SubjectItem, _ int) domain.Subject {
		return domain.Subject{Type: src.Type, ID: src.Code}
	})

	res, err := h.svc.BatchAttachPolicies(ctx.Request.Context(), subjects, req.PolicyCodes)
	if err != nil {
		return ginx.Result{}, err
	}

	return ginx.Result{
		Data: BatchAttachPolicyRes{
			Total:    res.Total,
			Inserted: res.Inserted,
			Ignored:  res.Ignored,
		},
	}, nil
}

func (h *Handler) BatchDetachPolicy(ctx *ginx.Context, req BatchDetachPolicyReq) (ginx.Result, error) {
	assignments := lo.Map(req.Assignments, func(a Assignment, _ int) domain.SubjectPolicyAssignment {
		return domain.SubjectPolicyAssignment{SubType: a.SubType, SubCode: a.SubCode, PolicyCode: a.PolicyCode}
	})

	affected, err := h.svc.BatchDetachPolicies(ctx.Request.Context(), assignments)
	if err != nil {
		return ginx.Result{}, err
	}

	return ginx.Result{
		Msg:  fmt.Sprintf("成功解绑 %d 条策略关联", affected),
		Data: affected,
	}, nil
}

func (h *Handler) GetPolicyDetail(ctx *ginx.Context) (ginx.Result, error) {
	code, err := ctx.Param("code").AsString()
	if err != nil {
		return ErrInvalidPolicyCode, err
	}

	// 1. 获取策略基本信息
	p, err := h.svc.GetPolicy(ctx.Request.Context(), code)
	if err != nil {
		return ErrGetPolicyFailed, err
	}

	// 2. 获取权限服务维度的摘要分析
	summary, err := h.permSvc.GetPolicySummary(ctx.Request.Context(), p)
	if err != nil {
		return ErrGetSummaryFailed, err
	}

	return ginx.Result{
		Data: RetriePolicySummaryRes{
			Policy: h.toVO(p),
			Services: lo.Map(summary.Services, func(src domain.PolicyServiceSummary, _ int) ServiceSummary {
				return ServiceSummary{
					ServiceCode:   src.ServiceCode,
					ServiceName:   src.ServiceName,
					Effect:        string(src.Effect),
					Level:         string(src.Level),
					GrantedCount:  src.GrantedCount,
					TotalCount:    src.TotalCount,
					ResourceScope: src.ResourceScope,
					Condition:     marshalOrDash(src.Conditions),
					Actions: lo.Map(src.Actions, func(pct domain.GrantedAction, _ int) ActionDetail {
						return ActionDetail{
							Code:        pct.Code,
							Name:        pct.Name,
							Group:       pct.Group,
							Resource:    strings.Join(pct.Resource, ", "),
							Condition:   marshalOrDash(pct.Condition),
							AccessScope: marshalOrDash(pct.AccessScope),
						}
					}),
				}
			}),
		},
	}, nil
}

func marshalOrDash(v any) string {
	if lo.IsEmpty(v) {
		return "-"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "-"
	}
	return string(b)
}

func (h *Handler) toVO(p domain.Policy) Policy {
	return Policy{
		ID:              p.ID,
		Name:            p.Name,
		Code:            p.Code,
		Desc:            p.Desc,
		Type:            uint8(p.Type),
		Ctime:           p.Ctime,
		AssignmentCount: p.AssignmentCount,
		Statement: lo.Map(p.Statement, func(s domain.Statement, _ int) Statement {
			return Statement{
				Effect:      string(s.Effect),
				Action:      s.Action,
				Resource:    s.Resource,
				Condition:   s.Condition,
				AccessScope: s.AccessScope,
			}
		}),
	}
}

func (h *Handler) DeletePolicy(ctx *ginx.Context) (ginx.Result, error) {
	code, err := ctx.Param("code").AsString()
	if err != nil {
		return ErrInvalidPolicyCode, nil
	}

	if err = h.svc.DeletePolicy(ctx.Request.Context(), code); err != nil {
		if errors.Is(err, errs.ErrDeleteSystemPolicy) {
			return ErrDeleteSystemPolicy, nil
		}
		if errors.Is(err, errs.ErrPolicyInUse) {
			return ErrPolicyInUse, nil
		}
		return ErrDeletePolicyFailed, err
	}

	return ginx.Result{
		Msg: "删除成功",
	}, nil
}

func (h *Handler) BatchDeletePolicies(ctx *ginx.Context, req BatchDeletePolicyReq) (ginx.Result, error) {
	if err := h.svc.BatchDeletePolicies(ctx.Request.Context(), req.Codes); err != nil {
		if errors.Is(err, errs.ErrDeleteSystemPolicy) {
			return ErrDeleteSystemPolicy, nil
		}
		if errors.Is(err, errs.ErrPolicyInUse) {
			return ErrPolicyInUse, nil
		}
		return ErrDeletePolicyFailed, err
	}

	return ginx.Result{
		Msg: "批量删除成功",
	}, nil
}

func (h *Handler) toStatementDomain(s Statement) domain.Statement {
	return domain.Statement{
		Effect:      domain.Effect(s.Effect),
		Action:      s.Action,
		Resource:    s.Resource,
		Condition:   s.Condition,
		AccessScope: s.AccessScope,
	}
}
