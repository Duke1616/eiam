package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/Duke1616/eiam/pkg/utils/batcher"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/gotomicro/ego/core/elog"
	"github.com/samber/lo"
	"github.com/spf13/viper"
)

var (
	// forwardHeaders 定义需要向下透传的 HTTP 标头白名单
	forwardHeaders = []string{"Authorization", personalTokenHeader, "Cookie", "X-Request-Id"}

	// bufferPool 复用 JSON 序列化 Buffer，高并发鉴权下避免频繁堆分配与 GC 压力
	bufferPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
)

// Option 配置 SDK 的可选函数式选项
type Option func(*SDK)

// WithTimeout 自定义远程鉴权超时时间
func WithTimeout(timeout time.Duration) Option {
	return func(s *SDK) {
		s.client.Timeout = timeout
	}
}

// WithClient 自定义 HTTP 客户端
func WithClient(client *http.Client) Option {
	return func(s *SDK) {
		if client != nil {
			s.client = client
		}
	}
}

// WithPathPrefix 配置路由路径前缀，统一对齐网关转发路径
func WithPathPrefix(prefix string) Option {
	return func(s *SDK) {
		s.pathPrefix = normalizePathPrefix(prefix)
	}
}

// WithServiceToken 配置微服务身份令牌，用于审计日志批量上报等服务间认证
func WithServiceToken(token string) Option {
	return func(s *SDK) {
		s.serviceToken = token
	}
}

// SDK 提供登录验证、权限鉴权与内生合规审计的统一集成 SDK
type SDK struct {
	baseURL      string
	client       *http.Client
	logger       *elog.Component
	pathPrefix   string
	serviceToken string
	batcher      *batcher.Batcher[OperationRecord]
}

// NewSDK 创建鉴权 SDK 实例 (服务名将通过 capability 自动感知识别)
func NewSDK(opts ...Option) *SDK {
	baseURL := viper.GetString("policy.auth_url")
	if baseURL == "" {
		panic("policy.auth_url 未配置，请在配置文件中声明 policy.auth_url")
	}
	return NewSDKWithURL(baseURL, opts...)
}

// NewSDKWithURL 创建鉴权 SDK 实例，显式传入地址
func NewSDKWithURL(baseURL string, opts ...Option) *SDK {
	baseURL = lo.CoalesceOrEmpty(baseURL, "http://127.0.0.1:8000")
	baseURL = strings.TrimRight(baseURL, "/")
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "http://" + baseURL
	}

	// 针对鉴权高并发调用场景调优的专用 Transport 连接池
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   100, // 显著突破标准库默认 2 的瓶颈
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	sdk := &SDK{
		baseURL: baseURL,
		client: &http.Client{
			Transport: transport,
			Timeout:   5 * time.Second, // 避免服务端卡死引发下游协程泄漏
		},
		logger: elog.DefaultLogger.With(elog.FieldComponentName("policy-sdk")),
	}

	for _, opt := range opts {
		opt(sdk)
	}

	// 启动企业级内生合规审计批处理引擎 (Fail-Safe 丢弃保护，业务执行 0ms 延迟损耗)
	sdk.batcher = batcher.NewBatcher(
		sdk.flushAuditBatch,
		batcher.WithLossReporter[OperationRecord](func(total, delta uint64) {
			sdk.logger.Error("内生操作审计上报丢失", elog.Int64("dropped_total", int64(total)), elog.Int64("dropped_since_last_report", int64(delta)))
		}),
		batcher.WithBatchSize[OperationRecord](50),
		batcher.WithBufferCap[OperationRecord](2000),
		batcher.WithFlushInterval[OperationRecord](500*time.Millisecond),
	)

	return sdk
}

// Close 优雅停止 SDK 并在进程退出前尽力刷出积压审计日志
func (s *SDK) Close() {
	if s.batcher != nil {
		s.batcher.Close()
	}
}

// flushAuditBatch 后台单协程批量聚合投递至 EIAM 服务端接收端点
func (s *SDK) flushAuditBatch(ctx context.Context, batch []OperationRecord) error {
	var res apiResult[struct {
		Received int `json:"received"`
		Accepted int `json:"accepted"`
		Failed   int `json:"failed"`
	}]
	if err := s.callAPIWithCtx(ctx, "/api/audit/batch", map[string]any{"records": batch}, &res); err != nil {
		return fmt.Errorf("上报审计批次: %w", err)
	}
	data := res.Data
	if data.Failed > 0 && data.Received == len(batch) && data.Accepted == len(batch)-data.Failed && data.Accepted >= 0 {
		return &batcher.PartialFailure{Failed: data.Failed}
	}
	if res.Code != 0 || data.Failed != 0 || (data.Received != 0 && (data.Received != len(batch) || data.Accepted != len(batch))) {
		return fmt.Errorf("审计批次未确认，业务码 %d", res.Code)
	}
	return nil
}

type checkLoginResp struct {
	Uid      json.Number `json:"uid"`
	TenantID json.Number `json:"tenant_id"`
	Username string      `json:"username"`
}

type checkPolicyReq struct {
	IncludeIdentity bool   `json:"include_identity,omitempty"`
	Service         string `json:"service"`  // 物理维度：定位哪个服务的 API
	Path            string `json:"path"`     // 物理维度
	Method          string `json:"method"`   // 物理维度
	Resource        string `json:"resource"` // 逻辑维度：判定哪个资源实例，如 "*" 或 "project:1"
}

type authorizeResult struct {
	pbac.Decision
	Audit    bool            `json:"audit"`
	Identity *checkLoginResp `json:"identity,omitempty"`
}

type apiResult[T any] struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data T      `json:"data"`
}

var (
	errInvalidUserID   = errors.New("登录凭据无效")
	errInvalidTenantID = errors.New("租户身份凭据无效")
)

// bind 将远端校验过的身份写入请求上下文。
func (identity checkLoginResp) bind(ctx *gin.Context) error {
	uid, err := identity.Uid.Int64()
	if err != nil || uid <= 0 {
		return errInvalidUserID
	}
	tid, err := identity.TenantID.Int64()
	if err != nil || tid <= 0 {
		return errInvalidTenantID
	}
	ctx.Request = ctx.Request.WithContext(ctxutil.WithUserInfo(ctx.Request.Context(), uid, tid, identity.Username))
	return nil
}

// CheckLogin 登录检查中间件
func (s *SDK) CheckLogin() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		var res apiResult[checkLoginResp]
		if err := s.callAPI(ctx, "/api/permission/check_login", nil, &res); err != nil {
			s.logger.Error("CheckLogin 远程鉴权失败", elog.FieldErr(err))
			ctx.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if err := res.Data.bind(ctx); err != nil {
			s.logger.Error("CheckLogin 身份解析失败", elog.FieldErr(err), elog.Any("data", res.Data))
			code := 401001
			if errors.Is(err, errInvalidTenantID) {
				code = 401002
			}
			ctx.AbortWithStatusJSON(http.StatusUnauthorized, ginx.Result{Code: code, Msg: err.Error()})
			return
		}
		ctx.Next()
	}
}

// AuthorizeWithRoutes 单次请求完成身份校验与授权，适用于有能力绑定的业务路由。
func (s *SDK) AuthorizeWithRoutes(routes *capability.RouteRegistry) gin.HandlerFunc {
	if routes == nil {
		panic("鉴权中间件需要能力路由注册表")
	}
	return s.checkPolicy(routes.LookupRequest)
}

func (s *SDK) checkPolicy(lookup func(*gin.Context) (capability.ResourceInfo, bool)) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		info, found := lookup(ctx)
		if !found {
			ctx.AbortWithStatus(http.StatusForbidden)
			return
		}

		req := checkPolicyReq{
			Service:         info.Service,
			Method:          ctx.Request.Method,
			Path:            s.resolvePolicyPath(ctx.FullPath()),
			IncludeIdentity: true,
		}
		var res apiResult[authorizeResult]
		if err := s.callAPI(ctx, "/api/permission/check_policy", req, &res); err != nil {
			code := http.StatusInternalServerError
			var status remoteStatusError
			if errors.As(err, &status) && int(status) == http.StatusUnauthorized {
				code = http.StatusUnauthorized
			}
			ctx.AbortWithStatus(code)
			return
		}
		if res.Code != 0 {
			ctx.AbortWithStatus(http.StatusBadGateway)
			return
		}

		if !s.allowPolicy(ctx, info, req.Method, req.Path, res.Data) {
			return
		}
		identity := res.Data.Identity
		if identity == nil || identity.Username == "" || identity.bind(ctx) != nil {
			ctx.AbortWithStatus(http.StatusBadGateway)
			return
		}
		ctx.Request = ctx.Request.WithContext(pbac.WithDecision(ctx.Request.Context(), res.Data.Decision))

		if !res.Data.Audit {
			ctx.Next()
			return
		}
		startedAt := time.Now()
		ctx.Next()
		s.recordPolicyAudit(ctx, info, req.Method, req.Path, startedAt)
	}
}

func (s *SDK) allowPolicy(ctx *gin.Context, info capability.ResourceInfo, method, path string, result authorizeResult) bool {
	if !result.Allowed {
		reason := lo.CoalesceOrEmpty(result.Reason, "没有权限执行该操作")
		s.logger.Warn("鉴权拒绝",
			elog.String("service", info.Service),
			elog.String("method", method),
			elog.String("path", path),
			elog.String("reason", reason))
		ctx.AbortWithStatusJSON(http.StatusForbidden, ginx.Result{
			Code: 403001,
			Msg:  reason,
		})
		return false
	}
	if result.FilterProfile != info.FilterProfile {
		s.logger.Warn("数据过滤画像不匹配拒绝",
			elog.String("expected", string(info.FilterProfile)),
			elog.String("actual", string(result.FilterProfile)))
		ctx.AbortWithStatusJSON(http.StatusForbidden, ginx.Result{
			Code: 403002,
			Msg:  "数据范围约束配置不匹配",
		})
		return false
	}

	return true
}

func (s *SDK) resolvePolicyPath(path string) string {
	path = lo.CoalesceOrEmpty(strings.TrimSpace(path), "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if s.pathPrefix == "" {
		return path
	}
	return lo.Ternary(path == "/", s.pathPrefix, s.pathPrefix+path)
}

func normalizePathPrefix(prefix string) string {
	trimmed := strings.Trim(strings.TrimSpace(prefix), "/")
	return lo.Ternary(trimmed == "", "", "/"+trimmed)
}

// callAPI 内部处理透传和请求发送
func (s *SDK) callAPI(ctx *gin.Context, path string, body any, out any) error {
	headers := make(http.Header, len(forwardHeaders))
	for _, key := range forwardHeaders {
		if val := ctx.GetHeader(key); val != "" {
			headers.Set(key, val)
		}
	}

	setCookie, err := s.doRequest(ctx.Request.Context(), path, body, headers, out)
	if setCookie != "" {
		ctx.Header("Set-Cookie", setCookie)
	}
	return err
}

func (s *SDK) callAPIWithCtx(ctx context.Context, path string, body any, out any) error {
	_, err := s.doRequest(ctx, path, body, nil, out)
	return err
}

type remoteStatusError int

func (e remoteStatusError) Error() string {
	return fmt.Sprintf("鉴权中心状态异常: %d", e)
}

func (s *SDK) doRequest(ctx context.Context, path string, body any, headers http.Header, out any) (string, error) {
	var bodyReader io.Reader = http.NoBody
	if body != nil {
		buf := bufferPool.Get().(*bytes.Buffer)
		buf.Reset()
		defer bufferPool.Put(buf)

		if err := json.NewEncoder(buf).Encode(body); err != nil {
			return "", err
		}
		bodyReader = buf
	}

	req, err := http.NewRequestWithContext(ctx, "POST", s.baseURL+path, bodyReader)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header[k] = v
	}
	if s.serviceToken != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+s.serviceToken)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.logger.Error("请求鉴权中心服务失败", elog.FieldErr(err), elog.String("path", path))
		return "", err
	}
	defer resp.Body.Close()

	setCookie := resp.Header.Get("Set-Cookie")
	if resp.StatusCode != http.StatusOK {
		return setCookie, remoteStatusError(resp.StatusCode)
	}

	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return setCookie, err
		}
	}
	return setCookie, nil
}
