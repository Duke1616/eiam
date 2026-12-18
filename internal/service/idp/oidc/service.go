package oidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	auditevt "github.com/Duke1616/eiam/internal/event/audit"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/repository/cache"
	"github.com/Duke1616/eiam/internal/service/idp"
	"github.com/Duke1616/eiam/internal/service/idp/claims"
	"github.com/Duke1616/eiam/internal/service/idp/oidc/grant"
	"github.com/Duke1616/eiam/internal/service/tenant"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/go-jose/go-jose/v4"
	"github.com/samber/lo"
	"github.com/spf13/viper"
	"gorm.io/gorm"
)

// AuthorizeRequest 授权码发起请求参数
type AuthorizeRequest struct {
	Version             int64
	ClientID            string   `json:"client_id"`
	RedirectURI         string   `json:"redirect_uri"`
	ResponseType        string   `json:"response_type"`
	Scopes              []string `json:"scopes"`
	State               string   `json:"state"`
	Nonce               string   `json:"nonce"`
	CodeChallenge       string   `json:"code_challenge"`
	CodeChallengeMethod string   `json:"code_challenge_method"`
	UserID              int64    `json:"user_id"`
	Username            string   `json:"username"`
	TenantID            int64    `json:"tenant_id"`
}

// AuthorizeResult 授权判定结果 (包含是否需要 Consent 页面交互)
type AuthorizeResult struct {
	RequireConsent bool   `json:"require_consent"`
	ConsentID      string `json:"consent_id,omitempty"`
	RedirectURL    string `json:"redirect_url"`
}

// IOidcService OpenID Connect / OAuth2.0 身份提供商核心协议服务接口
//
//go:generate mockgen -source=./service.go -package=oidcmocks -destination=./mocks/service.mock.go -typed IOidcService
type IOidcService interface {
	// Authorize 校验授权请求，对于第三方应用触发 Consent，对于第一方应用直接签发 Code
	Authorize(ctx context.Context, req AuthorizeRequest) (*AuthorizeResult, error)
	// GetConsentInfo 获取待确认的授权信息详情 (用于前端展示授权页面)
	// userID 为当前登录用户：consentID 走前信道传递，必须校验归属才能返回授权上下文
	GetConsentInfo(ctx context.Context, consentID string, userID int64) (*domain.ConsentInfo, error)
	// ConfirmConsent 用户提交授权确认 (同意或拒绝)，仅授权人本人可决策
	ConfirmConsent(ctx context.Context, consentID string, userID int64, approved bool) (string, error)
	// ExchangeToken 使用 Grant 策略模式分发换发 Token 请求 (支持 code / refresh_token)
	ExchangeToken(ctx context.Context, req domain.TokenRequest, issuerURL string) (*domain.OidcTokenResult, error)
	// RevokeToken 吊销指定的 AccessToken 或 RefreshToken (RFC 7009)
	RevokeToken(ctx context.Context, token, tokenTypeHint, clientID, clientSecret string) error
	// IntrospectToken 令牌自省端点 (RFC 7662)
	IntrospectToken(ctx context.Context, req domain.TokenIntrospectRequest) (*domain.TokenIntrospectResult, error)
	// GetUserInfo 根据 Access Token 解析并返回对应的用户信息
	GetUserInfo(ctx context.Context, tokenString string) (*domain.OidcUserInfo, error)
	// VerifyAccessToken 校验 OIDC Access Token（含吊销检查与公钥验签）并返回标准身份声明
	VerifyAccessToken(ctx context.Context, tokenString string) (domain.IDTokenClaims, error)
	// GetDiscoveryConfig 获取 OpenID Connect 自动发现元数据
	GetDiscoveryConfig(ctx context.Context, issuerURL string) domain.OidcDiscovery
	// GetJWKS 获取用于客户端验签的 JSON Web Key Set 公钥集
	GetJWKS(ctx context.Context) jose.JSONWebKeySet
}

// IService 兼容别名
type IService = IOidcService

type service struct {
	repo           repository.IApplicationRepository
	userRepo       repository.IUserRepository
	claimsResolver claims.IClaimsResolver
	tenantSvc      tenant.ITenantService
	cache          cache.IOidcCache
	km             IKeyManager
	auditProducer  auditevt.IAuditProducer
	grantHandlers  map[string]grant.IGrantHandler
}

// NewService 构造 IdP 协议服务实例
func NewService(
	repo repository.IApplicationRepository,
	userRepo repository.IUserRepository,
	claimsResolver claims.IClaimsResolver,
	tenantSvc tenant.ITenantService,
	cache cache.IOidcCache,
	km IKeyManager,
	auditProducer auditevt.IAuditProducer,
) IOidcService {
	s := &service{
		repo:           repo,
		userRepo:       userRepo,
		claimsResolver: claimsResolver,
		tenantSvc:      tenantSvc,
		cache:          cache,
		km:             km,
		auditProducer:  auditProducer,
	}

	secLogFn := func(ctx context.Context, app domain.Application, action, failReason string) {
		s.recordAudit(ctx, app.TenantID, action, app.ClientID, app.Name, domain.OpStatusFailed, failReason)
	}

	// 注册授权模式策略 (Strategy Pattern)
	s.grantHandlers = map[string]grant.IGrantHandler{
		"authorization_code": grant.NewAuthCodeGrantHandler(claimsResolver, cache, km, secLogFn),
		"refresh_token":      grant.NewRefreshTokenGrantHandler(claimsResolver, cache, km),
		"client_credentials": grant.NewClientCredentialsGrantHandler(km, secLogFn),
	}

	return s
}

// Authorize 核心授权决策
func (s *service) Authorize(ctx context.Context, req AuthorizeRequest) (*AuthorizeResult, error) {
	client, err := s.repo.FindByClientID(ctx, req.ClientID)
	if err != nil {
		return nil, errs.ErrApplicationNotFound
	}

	if !client.SupportsProtocol(domain.ProtocolOIDC) {
		return nil, fmt.Errorf("%w: 当前接入应用协议为 [%s], 不支持 OIDC/OAuth 2.0 授权流程", errs.ErrUnsupportedProtocol, client.Protocol.DisplayName())
	}

	if !client.HasRedirectURI(req.RedirectURI) {
		return nil, fmt.Errorf("%w: 请求传入 [%s], 合法白名单 %v", errs.ErrInvalidRedirectURI, req.RedirectURI, client.RedirectURIs)
	}

	// 1. 多租户准入校验：用户必须属于该应用所在的租户空间
	if err = s.checkTenantAccess(ctx, client.TenantID, req.UserID); err != nil {
		return nil, err
	}
	req.TenantID = client.TenantID

	// 2. 过滤有效 Scopes (使用 Domain 充血方法)
	validScopes := client.FilterAllowedScopes(req.Scopes)

	// 3. 第三方应用走 Consent 用户显式授权确认流程
	if !client.AutoConsent {
		return s.initiateConsentFlow(ctx, client, req, validScopes)
	}

	// 4. 第一方免确认应用直接签发 AuthCode 并回跳
	redirectURL, err := s.generateAndSaveAuthCode(ctx, req, validScopes)
	if err != nil {
		return nil, err
	}

	return &AuthorizeResult{
		RequireConsent: false,
		RedirectURL:    redirectURL,
	}, nil
}

// checkTenantAccess 校验用户是否具备该应用所在租户空间的成员访问权限
func (s *service) checkTenantAccess(ctx context.Context, tenantID, userID int64) error {
	targetCtx := ctxutil.WithTenantID(ctx, tenantID)
	hasAccess, err := s.tenantSvc.CheckUserTenantAccess(targetCtx, userID)
	if err != nil || !hasAccess {
		return errs.ErrTenantAccessDenied
	}
	return nil
}

// initiateConsentFlow 暂存授权确认上下文并构造 Consent 重定向结果
func (s *service) initiateConsentFlow(
	ctx context.Context,
	app domain.Application,
	req AuthorizeRequest,
	scopes []string,
) (*AuthorizeResult, error) {
	consentID, err := generateRandomString(24)
	if err != nil {
		return nil, fmt.Errorf("生成授权会话失败: %w", err)
	}

	consentInfo := domain.ConsentInfo{
		ConsentID:           consentID,
		Version:             req.Version,
		ClientID:            app.ClientID,
		ClientName:          app.Name,
		ClientLogo:          app.Logo,
		UserID:              req.UserID,
		Username:            req.Username,
		TenantID:            req.TenantID,
		RedirectURI:         req.RedirectURI,
		Scopes:              scopes,
		ScopeDescriptions:   domain.ResolveScopeDescriptions(scopes),
		State:               req.State,
		Nonce:               req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		CreatedAt:           time.Now().Unix(),
	}

	data, err := json.Marshal(consentInfo)
	if err != nil {
		return nil, fmt.Errorf("序列化授权信息失败: %w", err)
	}

	if err = s.cache.SaveConsentContext(ctx, consentKey(req.UserID, consentID), data); err != nil {
		return nil, fmt.Errorf("暂存授权上下文失败: %w", err)
	}

	consentURL := lo.CoalesceOrEmpty(
		viper.GetString("idp.oidc.consent_url"),
		viper.GetString("idp.consent_url"),
		"/consent",
	)

	return &AuthorizeResult{
		RequireConsent: true,
		ConsentID:      consentID,
		RedirectURL:    fmt.Sprintf("%s?consent_id=%s", consentURL, consentID),
	}, nil
}

// 按授权人隔离缓存键，其他登录用户的 GETDEL 不会消费本人的授权会话。
func consentKey(userID int64, id string) string { return fmt.Sprintf("%d:%s", userID, id) }

// GetConsentInfo 查询待用户确认的授权详情
func (s *service) GetConsentInfo(ctx context.Context, consentID string, userID int64) (*domain.ConsentInfo, error) {
	return readConsent(ctx, consentID, userID, s.cache.GetConsentContext)
}

func readConsent(ctx context.Context, consentID string, userID int64, load func(context.Context, string) ([]byte, error)) (*domain.ConsentInfo, error) {
	if userID <= 0 || consentID == "" {
		return nil, errs.ErrInvalidAuthRequest
	}
	data, err := load(ctx, consentKey(userID, consentID))
	if err != nil {
		return nil, fmt.Errorf("读取授权确认会话失败: %w", err)
	}
	if len(data) == 0 {
		return nil, errs.ErrInvalidAuthRequest
	}
	var info domain.ConsentInfo
	if err = json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("解析授权会话失败: %w", err)
	}
	if info.UserID != userID {
		return nil, errs.ErrInvalidAuthRequest
	}
	return &info, nil
}

// ConfirmConsent 用户点击确认或拒绝
func (s *service) ConfirmConsent(ctx context.Context, consentID string, userID int64, approved bool) (string, error) {
	info, err := readConsent(ctx, consentID, userID, s.cache.GetAndDelConsentContext)
	if err != nil {
		return "", err
	}

	// 用户拒绝授权：302 回跳带 error=access_denied
	if !approved {
		s.recordAudit(ctx, info.TenantID, "consent_denied", info.ClientID, info.ClientName, domain.OpStatusFailed, "用户拒绝授权")
		return buildErrorRedirectURL(info.RedirectURI, "access_denied", "用户拒绝了本次访问授权", info.State)
	}

	req := AuthorizeRequest{
		ClientID:            info.ClientID,
		Version:             info.Version,
		RedirectURI:         info.RedirectURI,
		ResponseType:        "code",
		Scopes:              info.Scopes,
		State:               info.State,
		Nonce:               info.Nonce,
		CodeChallenge:       info.CodeChallenge,
		CodeChallengeMethod: info.CodeChallengeMethod,
		UserID:              info.UserID,
		Username:            info.Username,
		TenantID:            info.TenantID,
	}

	s.recordAudit(ctx, info.TenantID, "consent_granted", info.ClientID, info.ClientName, domain.OpStatusSuccess, "")
	return s.generateAndSaveAuthCode(ctx, req, info.Scopes)
}

// ExchangeToken 使用策略模式分发处理各种 GrantType
func (s *service) ExchangeToken(ctx context.Context, req domain.TokenRequest, issuerURL string) (*domain.OidcTokenResult, error) {
	if req.GrantType == "" {
		req.GrantType = "authorization_code"
	}

	handler, ok := s.grantHandlers[req.GrantType]
	if !ok {
		return nil, fmt.Errorf("unsupported_grant_type: 不支持的授权模式 %s", req.GrantType)
	}

	client, err := s.repo.FindByClientID(ctx, req.ClientID)
	if err != nil {
		return nil, errs.ErrApplicationNotFound
	}

	if !client.SupportsProtocol(domain.ProtocolOIDC) {
		return nil, fmt.Errorf("unauthorized_client: 当前应用协议为 [%s], 不支持 OAuth 2.0 令牌交换", client.Protocol.DisplayName())
	}

	if !client.IsGrantTypeAllowed(req.GrantType) {
		return nil, fmt.Errorf("unauthorized_client: 应用未开通 %s 授权模式", req.GrantType)
	}

	result, err := handler.Handle(ctx, req, client, issuerURL)
	if err != nil {
		s.recordAudit(ctx, client.TenantID, "exchange_token", client.ClientID, client.Name, domain.OpStatusFailed, err.Error())
		return nil, err
	}

	s.recordAudit(ctx, client.TenantID, "exchange_token", client.ClientID, client.Name, domain.OpStatusSuccess, "")
	return result, nil
}

// RevokeToken 吊销 Token (RFC 7009)
func (s *service) RevokeToken(ctx context.Context, token, tokenTypeHint, clientID, clientSecret string) error {
	if token == "" {
		return nil // RFC 7009 规定 token 为空也应返回 200 OK
	}

	client, err := s.repo.FindByClientID(ctx, clientID)
	if err != nil {
		return errs.ErrApplicationNotFound
	}

	if !client.VerifySecret(clientSecret) {
		return errs.ErrApplicationSecretWrong
	}

	// 1. 若为 RefreshToken，直接从 Redis 会话中移除
	if err = s.cache.DeleteRefreshToken(ctx, token); err != nil {
		return fmt.Errorf("撤销刷新令牌: %w", err)
	}

	// 2. 将 Token 加入黑名单缓存 (24 小时过期)
	if err = s.cache.RevokeToken(ctx, token, 24*time.Hour); err != nil {
		return fmt.Errorf("保存令牌吊销状态: %w", err)
	}

	s.recordAudit(ctx, client.TenantID, "revoke_token", client.ClientID, client.Name, domain.OpStatusSuccess, "")
	return nil
}

// IntrospectToken 令牌自省查询 (RFC 7662)
func (s *service) IntrospectToken(ctx context.Context, req domain.TokenIntrospectRequest) (*domain.TokenIntrospectResult, error) {
	// 1. 客户端身份凭据校验 (RFC 7662 Section 2.1)
	client, err := s.repo.FindByClientID(ctx, req.ClientID)
	if err != nil {
		return nil, errs.ErrApplicationNotFound
	}
	if !client.VerifySecret(req.ClientSecret) {
		return nil, errs.ErrApplicationSecretWrong
	}

	// 2. 待自省令牌为空判定
	if req.Token == "" {
		return &domain.TokenIntrospectResult{Active: false}, nil
	}

	tokenClaims, err := s.VerifyAccessToken(ctx, req.Token)
	if err != nil {
		// RFC 7662 规定：令牌签名失效或已超时时，以 HTTP 200 返回 active: false
		return &domain.TokenIntrospectResult{Active: false}, nil
	}

	// 5. 校验通过，提取标准 Claims 构建活跃自省结果 (RFC 7662 Section 2.2)
	exp := int64(0)
	if tokenClaims.ExpiresAt != nil {
		exp = tokenClaims.ExpiresAt.Unix()
	}
	iat := int64(0)
	if tokenClaims.IssuedAt != nil {
		iat = tokenClaims.IssuedAt.Unix()
	}
	nbf := int64(0)
	if tokenClaims.NotBefore != nil {
		nbf = tokenClaims.NotBefore.Unix()
	}

	aud := make([]string, len(tokenClaims.Audience))
	copy(aud, tokenClaims.Audience)

	username := tokenClaims.PreferredUsername
	if username == "" {
		username = tokenClaims.Nickname
	}

	return &domain.TokenIntrospectResult{
		Active:    true,
		ClientID:  client.ClientID,
		Username:  username,
		TokenType: "Bearer",
		Exp:       exp,
		Iat:       iat,
		Nbf:       nbf,
		Sub:       tokenClaims.Subject,
		Aud:       aud,
		Iss:       tokenClaims.Issuer,
		Jti:       tokenClaims.ID,
		TenantID:  tokenClaims.TenantID,
		Roles:     tokenClaims.Roles,
	}, nil
}

// VerifyAccessToken 校验 OIDC Access Token（含吊销检查与公钥验签）并返回标准身份声明
func (s *service) VerifyAccessToken(ctx context.Context, tokenString string) (domain.IDTokenClaims, error) {
	tokenClaims, err := s.verifyToken(ctx, tokenString)
	if err != nil {
		return domain.IDTokenClaims{}, err
	}
	uid, parseErr := strconv.ParseInt(tokenClaims.Subject, 10, 64)
	if tokenClaims.ClientCredentials || parseErr != nil || uid <= 0 {
		return tokenClaims, nil
	}

	state, err := s.userRepo.ReadCredentialState(ctx, uid)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.IDTokenClaims{}, errs.ErrSessionInactive
	}
	if err != nil {
		return domain.IDTokenClaims{}, fmt.Errorf("校验令牌所属账号: %w", err)
	}
	if (domain.User{Status: state.Status}).IsDisabled() {
		return domain.IDTokenClaims{}, errs.ErrUserDisabled
	}
	if state.Version != tokenClaims.Version {
		return domain.IDTokenClaims{}, errs.ErrSessionInactive
	}
	return tokenClaims, nil
}

// verifyToken 共用签名和吊销检查，允许 UserInfo 用一次完整身份查询完成版本校验。
func (s *service) verifyToken(ctx context.Context, tokenString string) (domain.IDTokenClaims, error) {
	revoked, err := s.cache.IsTokenRevoked(ctx, tokenString)
	if err != nil {
		return domain.IDTokenClaims{}, fmt.Errorf("查询令牌吊销状态: %w", err)
	}
	if revoked {
		return domain.IDTokenClaims{}, fmt.Errorf("token 已被撤销: %w", errs.ErrInvalidToken)
	}

	var tokenClaims domain.IDTokenClaims
	if _, err = s.km.VerifyJWT(tokenString, &tokenClaims); err != nil {
		return domain.IDTokenClaims{}, fmt.Errorf("令牌无效或已过期: %w", errs.ErrInvalidToken)
	}
	return tokenClaims, nil
}

// GetUserInfo 解析令牌并返回标准用户信息。
func (s *service) GetUserInfo(ctx context.Context, tokenString string) (*domain.OidcUserInfo, error) {
	tokenClaims, err := s.verifyToken(ctx, tokenString)
	if err != nil {
		return nil, err
	}
	userID, _ := strconv.ParseInt(tokenClaims.Subject, 10, 64)
	var opts []claims.ResolveOption
	if !tokenClaims.ClientCredentials && userID > 0 {
		opts = append(opts, claims.WithExpectedVersion(tokenClaims.Version))
	}
	userClaims, err := s.claimsResolver.Resolve(ctx, claims.IdentityRef{
		TenantID: tokenClaims.TenantID,
		UserID:   userID,
		Username: tokenClaims.PreferredUsername,
	}, opts...)
	if err != nil {
		return nil, fmt.Errorf("解析用户身份声明失败: %w", err)
	}
	return userClaims.ToOidcUserInfo(), nil
}

// GetDiscoveryConfig 返回标准 OIDC 发现元数据
func (s *service) GetDiscoveryConfig(ctx context.Context, issuerURL string) domain.OidcDiscovery {
	trimmed := strings.TrimRight(issuerURL, "/")
	var opts []domain.OidcDiscoveryOption

	enableSLO := viper.GetBool("idp.oidc.enable_slo") || viper.GetBool("idp.enable_slo")
	if enableSLO {
		opts = append(opts, domain.WithEndSessionEndpoint(trimmed+"/oauth/v2/logout"))
	}

	return domain.NewOidcDiscovery(issuerURL, opts...)
}

// GetJWKS 获取公钥集合
func (s *service) GetJWKS(ctx context.Context) jose.JSONWebKeySet {
	return s.km.PublicKeySet()
}

// generateAndSaveAuthCode 生成 32 字节随机 AuthCode 并存入 Redis
func (s *service) generateAndSaveAuthCode(ctx context.Context, req AuthorizeRequest, scopes []string) (string, error) {
	code, err := generateRandomString(32)
	if err != nil {
		return "", fmt.Errorf("生成授权码失败: %w", err)
	}

	authCode := domain.AuthCode{
		Code:                code,
		Version:             req.Version,
		ClientID:            req.ClientID,
		UserID:              req.UserID,
		Username:            req.Username,
		TenantID:            req.TenantID,
		RedirectURI:         req.RedirectURI,
		Scopes:              scopes,
		Nonce:               req.Nonce,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		CreatedAt:           time.Now(),
	}

	data, err := json.Marshal(authCode)
	if err != nil {
		return "", fmt.Errorf("序列化授权码上下文失败: %w", err)
	}

	if err = s.cache.SaveAuthCodeContext(ctx, code, data); err != nil {
		return "", fmt.Errorf("缓存授权码失败: %w", err)
	}

	return authCode.BuildRedirectURL(req.State)
}

func (s *service) recordAudit(ctx context.Context, tenantID int64, action, resourceID, resourceName, status, failReason string) {
	idp.RecordAudit(ctx, s.auditProducer, tenantID, action, resourceID, resourceName, status, failReason)
}

func buildErrorRedirectURL(redirectURI, errCode, errDesc, state string) (string, error) {
	sep := "?"
	if strings.Contains(redirectURI, "?") {
		sep = "&"
	}
	res := fmt.Sprintf("%s%serror=%s&error_description=%s", redirectURI, sep, errCode, errDesc)
	if state != "" {
		res += "&state=" + state
	}
	return res, nil
}

// generateRandomString 生成指定长度的高强度加密随机字符串 (URL 安全)
func generateRandomString(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
