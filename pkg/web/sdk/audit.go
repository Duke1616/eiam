package sdk

import (
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/gin-gonic/gin"
)

// OperationRecord 微服务上报的操作审计数据载荷
type OperationRecord struct {
	TenantID     int64  `json:"tenant_id"`
	Service      string `json:"service"` // 业务微服务标识，如: ecmdb, etask
	OperatorID   int64  `json:"operator_id"`
	OperatorName string `json:"operator_name,omitempty"`
	Module       string `json:"module"`
	Action       string `json:"action"`
	ResourceID   string `json:"resource_id,omitempty"`
	ResourceName string `json:"resource_name,omitempty"`
	ResourceURN  string `json:"resource_urn"`
	AfterState   string `json:"after_state,omitempty"`
	Status       string `json:"status"`
	FailReason   string `json:"fail_reason,omitempty"`
	ClientIP     string `json:"client_ip"`
	UserAgent    string `json:"user_agent"`
	Ctime        int64  `json:"ctime"`
}

// extractParam 探测路由参数中的资源唯一标识
func extractParam(ctx *gin.Context) string {
	return capability.ExtractResourceParam(ctx)
}

// recordPolicyAudit 在业务 Handler 执行后记录已验证的身份和实际执行结果。
func (s *SDK) recordPolicyAudit(ctx *gin.Context, info capability.ResourceInfo, method, path string, startedAt time.Time) {
	var err error
	if len(ctx.Errors) > 0 {
		err = ctx.Errors.Last()
	}
	status, failReason := capability.EvaluateHTTPStatus(ctx.Writer.Status(), err)

	reqCtx := ctx.Request.Context()
	record := OperationRecord{
		TenantID:     ctxutil.GetTenantID(reqCtx).Int64(),
		Service:      info.Service,
		OperatorID:   ctxutil.GetUserID(reqCtx).Int64(),
		OperatorName: ctxutil.GetUsername(reqCtx),
		Module:       info.Group,
		Action:       info.Code,
		ResourceID:   extractParam(ctx),
		ResourceName: info.Name,
		ResourceURN:  capability.BuildApiURN(info.Service, method, path),
		AfterState:   ctx.Request.URL.RawQuery,
		Status:       status,
		FailReason:   failReason,
		ClientIP:     ctx.ClientIP(),
		UserAgent:    ctx.Request.UserAgent(),
		Ctime:        startedAt.UnixMilli(),
	}

	// 非阻塞投递至批处理器
	_ = s.batcher.Push(record)
}
