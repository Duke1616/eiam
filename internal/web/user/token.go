package user

import (
	"github.com/Duke1616/eiam/internal/domain"
	tokensvc "github.com/Duke1616/eiam/internal/service/token"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/ecodeclub/ginx"
	"github.com/ecodeclub/ginx/session"
	"github.com/samber/lo"
)

// CreatePersonalToken 在当前租户空间下为当前登录用户创建个人 API Token
func (h *Handler) CreatePersonalToken(ctx *ginx.Context, req CreatePersonalTokenReq, sess session.Session) (ginx.Result, error) {
	claims := sess.Claims()
	tid := ctxutil.GetTenantID(ctx.Request.Context()).Int64()
	if tid <= 0 {
		tid, _ = claims.Get("tenant_id").AsInt64()
	}

	pt, err := h.tokenSvc.Create(ctx.Request.Context(), tokensvc.CreatePersonalTokenReq{
		TenantID:  tid,
		UserID:    claims.Uid,
		Name:      req.Name,
		ExpiresAt: req.ExpiresAt,
	})
	if err != nil {
		return ginx.Result{Msg: "创建个人 API Token 失败"}, err
	}
	return ginx.Result{Data: toPersonalTokenVO(pt, true)}, nil
}

// ListPersonalTokens 查询当前用户在当前租户下创建的个人 API Token 列表
func (h *Handler) ListPersonalTokens(ctx *ginx.Context, sess session.Session) (ginx.Result, error) {
	pts, err := h.tokenSvc.ListMine(ctx.Request.Context(), sess.Claims().Uid)
	if err != nil {
		return ginx.Result{Msg: "查询个人 API Token 列表失败"}, err
	}
	return ginx.Result{
		Data: lo.Map(pts, func(item domain.PersonalToken, _ int) PersonalTokenVO {
			return toPersonalTokenVO(item, false)
		}),
	}, nil
}

// UpdatePersonalTokenStatus 启用或禁用自己的个人 API Token
func (h *Handler) UpdatePersonalTokenStatus(ctx *ginx.Context, req UpdatePersonalTokenStatusReq, sess session.Session) (ginx.Result, error) {
	if err := h.tokenSvc.UpdateStatus(ctx.Request.Context(), req.ID, sess.Claims().Uid, domain.Status(req.Status)); err != nil {
		return ginx.Result{Msg: "更新个人 API Token 状态失败"}, err
	}
	return ginx.Result{Msg: "更新成功"}, nil
}

// DeletePersonalToken 删除自己的个人 API Token
func (h *Handler) DeletePersonalToken(ctx *ginx.Context, sess session.Session) (ginx.Result, error) {
	id, err := ctx.Param("id").AsInt64()
	if err != nil || id <= 0 {
		return ginx.Result{Msg: "无效的 Token ID"}, err
	}
	if err := h.tokenSvc.Delete(ctx.Request.Context(), id, sess.Claims().Uid); err != nil {
		return ginx.Result{Msg: "删除个人 API Token 失败"}, err
	}
	return ginx.Result{Msg: "删除成功"}, nil
}

func toPersonalTokenVO(pt domain.PersonalToken, includeRaw bool) PersonalTokenVO {
	vo := PersonalTokenVO{
		ID:          pt.ID,
		TenantID:    pt.TenantID,
		Name:        pt.Name,
		TokenPrefix: pt.TokenPrefix,
		ExpiresAt:   pt.ExpiresAt,
		Status:      uint8(pt.Status),
		Ctime:       pt.Ctime,
	}
	if includeRaw {
		vo.RawToken = pt.RawToken
	}
	return vo
}
