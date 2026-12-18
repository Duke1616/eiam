package oidc

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	auditmocks "github.com/Duke1616/eiam/internal/event/audit/mocks"
	cachemocks "github.com/Duke1616/eiam/internal/repository/cache/mocks"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/Duke1616/eiam/internal/service/idp/claims"
	claimsmocks "github.com/Duke1616/eiam/internal/service/idp/claims/mocks"
	permissionmocks "github.com/Duke1616/eiam/internal/service/permission/mocks"
	tenantmocks "github.com/Duke1616/eiam/internal/service/tenant/mocks"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func newTestKeyManager(t *testing.T) IKeyManager {
	km, err := NewKeyManager("test-key-1", "")
	require.NoError(t, err)
	return km
}

func TestService_Authorize_AutoConsent(t *testing.T) {
	testCases := []struct {
		name    string
		mock    func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService)
		req     AuthorizeRequest
		wantErr error
		check   func(t *testing.T, res *AuthorizeResult)
	}{
		{
			name: "第一方应用-自动授权生成Code",
			mock: func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService) {
				repo := repomocks.NewMockIApplicationRepository(ctrl)
				c := cachemocks.NewMockIOidcCache(ctrl)
				tenantSvc := tenantmocks.NewMockITenantService(ctrl)

				repo.EXPECT().FindByClientID(gomock.Any(), "client_1").Return(domain.Application{
					TenantID:     1,
					ClientID:     "client_1",
					AutoConsent:  true,
					RedirectURIs: []string{"https://app.example.com/callback"},
					Scopes:       []string{"openid", "profile"},
				}, nil)

				tenantSvc.EXPECT().EnsureMember(gomock.Any(), int64(1), int64(10)).Return(nil)
				c.EXPECT().SaveAuthCodeContext(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)

				return repo, c, tenantSvc
			},
			req: AuthorizeRequest{
				ClientID:     "client_1",
				RedirectURI:  "https://app.example.com/callback",
				ResponseType: "code",
				Scopes:       []string{"openid", "profile"},
				State:        "state_xyz",
				UserID:       10,
				Username:     "alice",
				TenantID:     1,
			},
			wantErr: nil,
			check: func(t *testing.T, res *AuthorizeResult) {
				assert.False(t, res.RequireConsent)
				assert.NotEmpty(t, res.RedirectURL)
				parsed, err := url.Parse(res.RedirectURL)
				assert.NoError(t, err)
				assert.NotEmpty(t, parsed.Query().Get("code"))
				assert.Equal(t, "state_xyz", parsed.Query().Get("state"))
			},
		},
		{
			name: "客户端不存在-返回错误",
			mock: func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService) {
				repo := repomocks.NewMockIApplicationRepository(ctrl)
				c := cachemocks.NewMockIOidcCache(ctrl)
				tenantSvc := tenantmocks.NewMockITenantService(ctrl)

				repo.EXPECT().FindByClientID(gomock.Any(), "unknown_client").Return(domain.Application{}, errs.ErrApplicationNotFound)

				return repo, c, tenantSvc
			},
			req: AuthorizeRequest{
				ClientID:    "unknown_client",
				RedirectURI: "https://app.example.com/callback",
			},
			wantErr: errs.ErrApplicationNotFound,
		},
		{
			name: "专属租户应用-用户跨活跃租户访问但拥有目标租户成员资格-准入成功并绑定应用租户",
			mock: func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService) {
				repo := repomocks.NewMockIApplicationRepository(ctrl)
				c := cachemocks.NewMockIOidcCache(ctrl)
				tenantSvc := tenantmocks.NewMockITenantService(ctrl)

				repo.EXPECT().FindByClientID(gomock.Any(), "tenant_10_app").Return(domain.Application{
					TenantID:     10,
					ClientID:     "tenant_10_app",
					AutoConsent:  true,
					RedirectURIs: []string{"https://app10.example.com/callback"},
					Scopes:       []string{"openid"},
				}, nil)

				// 校验用户是否为租户 10 的成员 (返回 true)
				tenantSvc.EXPECT().EnsureMember(gomock.Any(), int64(10), int64(100)).Return(nil)

				c.EXPECT().SaveAuthCodeContext(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
					func(ctx context.Context, code string, data []byte) error {
						var authCode domain.AuthCode
						assert.NoError(t, json.Unmarshal(data, &authCode))
						// 确保签发出来的 AuthCode 中租户上下文绑定为应用所属租户 10，而非用户在主站活跃的租户 20
						assert.Equal(t, int64(10), authCode.TenantID)
						return nil
					},
				)

				return repo, c, tenantSvc
			},
			req: AuthorizeRequest{
				ClientID:     "tenant_10_app",
				RedirectURI:  "https://app10.example.com/callback",
				ResponseType: "code",
				Scopes:       []string{"openid"},
				UserID:       100,
				Username:     "bob",
				TenantID:     20, // 用户在主站会话处于租户 20
			},
			wantErr: nil,
			check: func(t *testing.T, res *AuthorizeResult) {
				assert.False(t, res.RequireConsent)
				assert.NotEmpty(t, res.RedirectURL)
			},
		},
		{
			name: "专属租户应用-用户非目标租户成员-准入被拒绝",
			mock: func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService) {
				repo := repomocks.NewMockIApplicationRepository(ctrl)
				c := cachemocks.NewMockIOidcCache(ctrl)
				tenantSvc := tenantmocks.NewMockITenantService(ctrl)

				repo.EXPECT().FindByClientID(gomock.Any(), "tenant_10_app").Return(domain.Application{
					TenantID:     10,
					ClientID:     "tenant_10_app",
					RedirectURIs: []string{"https://app10.example.com/callback"},
				}, nil)

				// 用户非租户 10 成员
				tenantSvc.EXPECT().EnsureMember(gomock.Any(), int64(10), int64(100)).Return(errs.ErrTenantAccessDenied)

				return repo, c, tenantSvc
			},
			req: AuthorizeRequest{
				ClientID:    "tenant_10_app",
				RedirectURI: "https://app10.example.com/callback",
				UserID:      100,
				TenantID:    20,
			},
			wantErr: errs.ErrTenantAccessDenied,
		},
		{
			name: "系统租户应用-用户具备系统租户权限准入成功",
			mock: func(ctrl *gomock.Controller) (*repomocks.MockIApplicationRepository, *cachemocks.MockIOidcCache, *tenantmocks.MockITenantService) {
				repo := repomocks.NewMockIApplicationRepository(ctrl)
				c := cachemocks.NewMockIOidcCache(ctrl)
				tenantSvc := tenantmocks.NewMockITenantService(ctrl)

				repo.EXPECT().FindByClientID(gomock.Any(), "system_global_app").Return(domain.Application{
					TenantID:     1, // 系统根租户应用
					ClientID:     "system_global_app",
					AutoConsent:  true,
					RedirectURIs: []string{"https://gitlab.example.com/callback"},
					Scopes:       []string{"openid"},
				}, nil)

				tenantSvc.EXPECT().EnsureMember(gomock.Any(), int64(1), int64(100)).Return(nil)
				c.EXPECT().SaveAuthCodeContext(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)

				return repo, c, tenantSvc
			},
			req: AuthorizeRequest{
				ClientID:     "system_global_app",
				RedirectURI:  "https://gitlab.example.com/callback",
				ResponseType: "code",
				Scopes:       []string{"openid"},
				UserID:       100,
				Username:     "developer",
				TenantID:     20,
			},
			wantErr: nil,
			check: func(t *testing.T, res *AuthorizeResult) {
				assert.False(t, res.RequireConsent)
				assert.NotEmpty(t, res.RedirectURL)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			repo, oidcCache, tenantSvc := tc.mock(ctrl)
			claimsResolver := claimsmocks.NewMockIClaimsResolver(ctrl)
			audit := auditmocks.NewMockIAuditProducer(ctrl)
			km := newTestKeyManager(t)

			svc := NewService(repo, nil, claimsResolver, tenantSvc, oidcCache, km, audit)
			res, err := svc.Authorize(context.Background(), tc.req)
			if tc.wantErr != nil {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				if tc.check != nil {
					tc.check(t, res)
				}
			}
		})
	}
}

func TestService_ConsentFlow(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := repomocks.NewMockIApplicationRepository(ctrl)
	claimsResolver := claimsmocks.NewMockIClaimsResolver(ctrl)
	oidcCache := cachemocks.NewMockIOidcCache(ctrl)
	audit := auditmocks.NewMockIAuditProducer(ctrl)
	km := newTestKeyManager(t)

	audit.EXPECT().RecordOperation(gomock.Any(), gomock.Any()).Return(nil).AnyTimes().AnyTimes()

	consentInfo := domain.ConsentInfo{
		ConsentID:   "consent_123",
		ClientID:    "app_grafana",
		ClientName:  "Grafana",
		UserID:      101,
		Username:    "admin",
		TenantID:    1,
		RedirectURI: "https://grafana.example.com/callback",
		Scopes:      []string{"openid", "email"},
		State:       "state_111",
		CreatedAt:   time.Now().Unix(),
	}
	data, _ := json.Marshal(consentInfo)

	// 1. 获取 Consent 详情 (只读缓存)：非授权人不得读取应用与权限清单
	oidcCache.EXPECT().GetConsentContext(gomock.Any(), "999:consent_123").Return(nil, nil)
	oidcCache.EXPECT().GetConsentContext(gomock.Any(), "101:consent_123").Return(data, nil)

	tenantSvc := tenantmocks.NewMockITenantService(ctrl)
	svc := NewService(repo, nil, claimsResolver, tenantSvc, oidcCache, km, audit)
	_, err := svc.GetConsentInfo(context.Background(), "consent_123", 999)
	assert.ErrorIs(t, err, errs.ErrInvalidAuthRequest)

	info, err := svc.GetConsentInfo(context.Background(), "consent_123", 101)
	assert.NoError(t, err)
	assert.Equal(t, "Grafana", info.ClientName)

	// 2. 用户点击拒绝
	oidcCache.EXPECT().GetAndDelConsentContext(gomock.Any(), "999:consent_123").Return(nil, nil)
	oidcCache.EXPECT().GetAndDelConsentContext(gomock.Any(), "101:consent_123").Return(data, nil)
	_, err = svc.ConfirmConsent(context.Background(), "consent_123", 999, false)
	assert.ErrorIs(t, err, errs.ErrInvalidAuthRequest)
	deniedURL, err := svc.ConfirmConsent(context.Background(), "consent_123", 101, false)
	assert.NoError(t, err)
	assert.Contains(t, deniedURL, "error=access_denied")

	// 3. 用户点击同意
	oidcCache.EXPECT().GetAndDelConsentContext(gomock.Any(), "101:consent_123").Return(data, nil)
	oidcCache.EXPECT().SaveAuthCodeContext(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
	approvedURL, err := svc.ConfirmConsent(context.Background(), "consent_123", 101, true)
	assert.NoError(t, err)
	assert.Contains(t, approvedURL, "code=")
	assert.Contains(t, approvedURL, "state=state_111")
}

func TestService_ExchangeToken_RefreshToken_Rotation(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := repomocks.NewMockIApplicationRepository(ctrl)
	tenantSvc := tenantmocks.NewMockITenantService(ctrl)
	oidcCache := cachemocks.NewMockIOidcCache(ctrl)
	audit := auditmocks.NewMockIAuditProducer(ctrl)
	km := newTestKeyManager(t)

	audit.EXPECT().RecordOperation(gomock.Any(), gomock.Any()).Return(nil).AnyTimes().AnyTimes()

	rawSecret := "secret_rot"
	hash, _ := bcrypt.GenerateFromPassword([]byte(rawSecret), bcrypt.DefaultCost)

	repo.EXPECT().FindByClientID(gomock.Any(), "client_backend").Return(domain.Application{
		ClientID:         "client_backend",
		ClientSecretHash: string(hash),
		GrantTypes:       []string{"authorization_code", "refresh_token"},
		Scopes:           []string{"openid", "profile"},
	}, nil).AnyTimes()

	refreshSession := domain.RefreshTokenSession{
		RefreshToken: "old_refresh_token_123",
		ClientID:     "client_backend",
		UserID:       2001,
		Username:     "backend_user",
		TenantID:     1,
		Scopes:       []string{"openid", "profile"},
	}
	sessBytes, _ := json.Marshal(refreshSession)

	// 轮转校验：读取并删除旧 Token，写入新 Token
	oidcCache.EXPECT().GetRefreshToken(gomock.Any(), "old_refresh_token_123").Return(sessBytes, nil)
	oidcCache.EXPECT().RotateRefreshToken(gomock.Any(), gomock.Any(), "old_refresh_token_123", gomock.Any(), gomock.Any(), gomock.Any()).Return(true, nil)
	claimsResolver := claimsmocks.NewMockIClaimsResolver(ctrl)
	claimsResolver.EXPECT().Resolve(gomock.Any(), claims.IdentityRef{TenantID: 1, UserID: 2001, Username: "backend_user"}, gomock.Any()).Return(claims.Claims{
		Subject:  "2001",
		UserID:   2001,
		Username: "backend_user",
		Email:    "backend@example.com",
		Roles:    []string{"developer"},
		TenantID: 1,
	}, nil)

	svc := NewService(repo, nil, claimsResolver, tenantSvc, oidcCache, km, audit)

	res, err := svc.ExchangeToken(context.Background(), domain.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client_backend",
		ClientSecret: rawSecret,
		RefreshToken: "old_refresh_token_123",
	}, "https://eiam.example.com")

	assert.NoError(t, err)
	assert.NotEmpty(t, res.AccessToken)
	assert.NotEmpty(t, res.RefreshToken)
	assert.NotEqual(t, "old_refresh_token_123", res.RefreshToken)
}

func TestService_RevokeToken(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := repomocks.NewMockIApplicationRepository(ctrl)
	claimsResolver := claimsmocks.NewMockIClaimsResolver(ctrl)
	tenantSvc := tenantmocks.NewMockITenantService(ctrl)
	oidcCache := cachemocks.NewMockIOidcCache(ctrl)
	audit := auditmocks.NewMockIAuditProducer(ctrl)
	km := newTestKeyManager(t)

	audit.EXPECT().RecordOperation(gomock.Any(), gomock.Any()).Return(nil).AnyTimes().AnyTimes()

	rawSecret := "secret_rev"
	hash, _ := bcrypt.GenerateFromPassword([]byte(rawSecret), bcrypt.DefaultCost)

	repo.EXPECT().FindByClientID(gomock.Any(), "client_rev").Return(domain.Application{
		ClientID:         "client_rev",
		ClientSecretHash: string(hash),
	}, nil)

	oidcCache.EXPECT().DeleteRefreshToken(gomock.Any(), "target_token").Return(nil)
	oidcCache.EXPECT().RevokeToken(gomock.Any(), "target_token", 24*time.Hour).Return(nil)

	svc := NewService(repo, nil, claimsResolver, tenantSvc, oidcCache, km, audit)

	err := svc.RevokeToken(context.Background(), "target_token", "refresh_token", "client_rev", rawSecret)
	assert.NoError(t, err)
}

func TestService_GetDiscoveryConfig(t *testing.T) {
	svc := NewService(nil, nil, nil, nil, nil, nil, nil)

	t.Run("默认配置下不暴露 end_session 且标准暴露 revocation", func(t *testing.T) {
		viper.Set("idp.enable_slo", false)

		disc := svc.GetDiscoveryConfig(context.Background(), "https://eiam.example.com")
		assert.Empty(t, disc.EndSessionEndpoint)
		assert.Equal(t, "https://eiam.example.com/oauth/v2/revoke", disc.RevocationEndpoint)

		// 序列化后验证 JSON 中 omitempty
		raw, err := json.Marshal(disc)
		assert.NoError(t, err)
		assert.NotContains(t, string(raw), "end_session_endpoint")
		assert.Contains(t, string(raw), "revocation_endpoint")
	})

	t.Run("显式开启 SLO 时暴露端点", func(t *testing.T) {
		viper.Set("idp.enable_slo", true)
		disc := svc.GetDiscoveryConfig(context.Background(), "https://eiam.example.com")
		assert.Equal(t, "https://eiam.example.com/oauth/v2/logout", disc.EndSessionEndpoint)

		raw, err := json.Marshal(disc)
		assert.NoError(t, err)
		assert.Contains(t, string(raw), "end_session_endpoint")
	})

	t.Run("自省端点与客户端凭据模式包含在元数据中", func(t *testing.T) {
		disc := svc.GetDiscoveryConfig(context.Background(), "https://eiam.example.com")
		assert.Equal(t, "https://eiam.example.com/oauth/v2/introspect", disc.IntrospectionEndpoint)
		assert.Contains(t, disc.GrantTypesSupported, "client_credentials")
	})
}

func TestService_ExchangeToken_ClientCredentials(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := repomocks.NewMockIApplicationRepository(ctrl)
	km := newTestKeyManager(t)
	audit := auditmocks.NewMockIAuditProducer(ctrl)

	rawSecret := "client-secret-123"
	hash, _ := bcrypt.GenerateFromPassword([]byte(rawSecret), bcrypt.DefaultCost)

	repo.EXPECT().FindByClientID(gomock.Any(), "m2m-app").Return(domain.Application{
		TenantID:         200,
		ClientID:         "m2m-app",
		ClientSecretHash: string(hash),
		Protocol:         domain.ProtocolOIDC,
		GrantTypes:       []string{"client_credentials"},
		Scopes:           []string{"m2m:read"},
	}, nil)

	audit.EXPECT().RecordOperation(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()

	svc := NewService(repo, nil, nil, nil, nil, km, audit)

	res, err := svc.ExchangeToken(context.Background(), domain.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "m2m-app",
		ClientSecret: rawSecret,
		Scope:        "m2m:read",
	}, "https://eiam.example.com")

	require.NoError(t, err)
	assert.NotEmpty(t, res.AccessToken)
	assert.Equal(t, "Bearer", res.TokenType)
	assert.Equal(t, "m2m:read", res.Scope)
	assert.Empty(t, res.RefreshToken)
	assert.Empty(t, res.IDToken)
}

func TestService_IntrospectToken_TableDriven(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	km := newTestKeyManager(t)
	rawSecret := "secret-introspect"
	hash, _ := bcrypt.GenerateFromPassword([]byte(rawSecret), bcrypt.DefaultCost)

	baseApp := domain.Application{
		TenantID:         1,
		ClientID:         "introspect-client",
		ClientSecretHash: string(hash),
	}

	// 提前使用合法密钥签发一个 Access Token
	now := time.Now()
	validToken, err := km.SignJWT(domain.IDTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://eiam.example.com",
			Subject:   "user-999",
			Audience:  jwt.ClaimStrings{"introspect-client"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "jti-12345",
		},
		PreferredUsername: "alice",
		TenantID:          1,
	})
	require.NoError(t, err)

	testCases := []struct {
		name         string
		req          domain.TokenIntrospectRequest
		setupMock    func(repo *repomocks.MockIApplicationRepository, cache *cachemocks.MockIOidcCache)
		expectedErr  error
		expectActive bool
		verifyResult func(t *testing.T, res *domain.TokenIntrospectResult)
	}{
		{
			name: "有效令牌自省返回 active: true 与 Claims",
			req: domain.TokenIntrospectRequest{
				Token:        validToken,
				ClientID:     "introspect-client",
				ClientSecret: rawSecret,
			},
			setupMock: func(repo *repomocks.MockIApplicationRepository, cache *cachemocks.MockIOidcCache) {
				repo.EXPECT().FindByClientID(gomock.Any(), "introspect-client").Return(baseApp, nil)
				cache.EXPECT().IsTokenRevoked(gomock.Any(), validToken).Return(false, nil)
			},
			expectActive: true,
			verifyResult: func(t *testing.T, res *domain.TokenIntrospectResult) {
				assert.True(t, res.Active)
				assert.Equal(t, "user-999", res.Sub)
				assert.Equal(t, "alice", res.Username)
				assert.Equal(t, "introspect-client", res.ClientID)
				assert.Equal(t, int64(1), res.TenantID)
			},
		},
		{
			name: "已被撤销(Revoked)的令牌自省返回 active: false",
			req: domain.TokenIntrospectRequest{
				Token:        validToken,
				ClientID:     "introspect-client",
				ClientSecret: rawSecret,
			},
			setupMock: func(repo *repomocks.MockIApplicationRepository, cache *cachemocks.MockIOidcCache) {
				repo.EXPECT().FindByClientID(gomock.Any(), "introspect-client").Return(baseApp, nil)
				cache.EXPECT().IsTokenRevoked(gomock.Any(), validToken).Return(true, nil)
			},
			expectActive: false,
		},
		{
			name: "篡改伪造的令牌自省返回 active: false",
			req: domain.TokenIntrospectRequest{
				Token:        "invalid.forged.jwt.token",
				ClientID:     "introspect-client",
				ClientSecret: rawSecret,
			},
			setupMock: func(repo *repomocks.MockIApplicationRepository, cache *cachemocks.MockIOidcCache) {
				repo.EXPECT().FindByClientID(gomock.Any(), "introspect-client").Return(baseApp, nil)
				cache.EXPECT().IsTokenRevoked(gomock.Any(), "invalid.forged.jwt.token").Return(false, nil)
			},
			expectActive: false,
		},
		{
			name: "客户端凭证错误抛出未经授权错误",
			req: domain.TokenIntrospectRequest{
				Token:        validToken,
				ClientID:     "introspect-client",
				ClientSecret: "wrong-secret",
			},
			setupMock: func(repo *repomocks.MockIApplicationRepository, cache *cachemocks.MockIOidcCache) {
				repo.EXPECT().FindByClientID(gomock.Any(), "introspect-client").Return(baseApp, nil)
			},
			expectedErr: errs.ErrApplicationSecretWrong,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := repomocks.NewMockIApplicationRepository(ctrl)
			cache := cachemocks.NewMockIOidcCache(ctrl)

			tc.setupMock(repo, cache)

			svc := NewService(repo, nil, nil, nil, cache, km, nil)
			res, err := svc.IntrospectToken(context.Background(), tc.req)

			if tc.expectedErr != nil {
				assert.ErrorIs(t, err, tc.expectedErr)
				assert.Nil(t, res)
			} else {
				require.NoError(t, err)
				require.NotNil(t, res)
				assert.Equal(t, tc.expectActive, res.Active)
				if tc.verifyResult != nil {
					tc.verifyResult(t, res)
				}
			}
		})
	}
}

func TestVerifyAccessTokenChecksAccountVersion(t *testing.T) {
	km := newTestKeyManager(t)
	accessToken, err := km.SignJWT(domain.IDTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "7",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		TenantID: 3,
		Version:  1,
	})
	require.NoError(t, err)

	testCases := []struct {
		name      string
		version   int64
		status    domain.Status
		lookupErr error
		wantErr   error
	}{
		{name: "版本一致", version: 1},
		{name: "重新启用后旧令牌仍失效", version: 2, wantErr: errs.ErrSessionInactive},
		{name: "停用账号拒绝令牌", status: domain.StatusDisable, wantErr: errs.ErrUserDisabled},
		{name: "已删除账号拒绝令牌", lookupErr: gorm.ErrRecordNotFound, wantErr: errs.ErrSessionInactive},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			cache := cachemocks.NewMockIOidcCache(ctrl)
			users := repomocks.NewMockIUserRepository(ctrl)
			cache.EXPECT().IsTokenRevoked(gomock.Any(), accessToken).Return(false, nil)
			users.EXPECT().ReadCredentialState(gomock.Any(), int64(7)).
				Return(domain.CredentialState{Version: tc.version, Status: tc.status}, tc.lookupErr)
			svc := NewService(nil, users, nil, nil, cache, km, nil)
			_, err := svc.VerifyAccessToken(context.Background(), accessToken)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestGetUserInfoResolvesIdentityOnce 锁定 userinfo 的解析成本与失败分层：
// 账号实体只解析一次，且只有确定性结论才被翻译成凭据失效。
func TestGetUserInfoResolvesIdentityOnce(t *testing.T) {
	km := newTestKeyManager(t)
	accessToken, err := km.SignJWT(domain.IDTokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "7",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		TenantID: 3,
		Version:  1,
	})
	require.NoError(t, err)

	testCases := []struct {
		wantRoles []string
		findErr   error
		user      domain.User
		wantErr   error
		name      string
	}{
		{
			name:      "一次完整身份查询返回资料和角色",
			user:      domain.User{ID: 7, Username: "alice", Status: domain.StatusActive, Version: 1},
			wantRoles: []string{"dev"},
		},
		{
			name:    "已启用账号拒绝旧版本令牌",
			user:    domain.User{ID: 7, Username: "alice", Status: domain.StatusActive, Version: 2},
			wantErr: errs.ErrSessionInactive,
		},
		{
			name:    "账号已停用属于确定性拒绝",
			user:    domain.User{ID: 7, Username: "alice", Status: domain.StatusDisable, Version: 1},
			wantErr: errs.ErrUserDisabled,
		},
		{
			name:    "账号已注销翻译成凭据失效而非服务故障",
			findErr: gorm.ErrRecordNotFound,
			wantErr: errs.ErrSessionInactive,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			userRepo := repomocks.NewMockIUserRepository(ctrl)
			permSvc := permissionmocks.NewMockIPermissionService(ctrl)
			cache := cachemocks.NewMockIOidcCache(ctrl)
			cache.EXPECT().IsTokenRevoked(gomock.Any(), accessToken).Return(false, nil)
			userRepo.EXPECT().FindById(gomock.Any(), int64(7)).Return(tc.user, tc.findErr).Times(1)
			if tc.wantErr == nil {
				permSvc.EXPECT().GetRolesForUser(gomock.Any(), "alice").Return(tc.wantRoles, nil)
			}

			svc := NewService(nil, userRepo, claims.NewClaimsResolver(userRepo, permSvc), nil, cache, km, nil)
			info, err := svc.GetUserInfo(context.Background(), accessToken)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "7", info.Subject)
			assert.Equal(t, tc.wantRoles, info.Roles)
		})
	}
}

func TestReadConsent(t *testing.T) {
	testCases := []struct {
		name     string
		data     string
		loadErr  error
		wantErr  error
		wantInfo *domain.ConsentInfo
	}{
		{
			name:     "本人读取有效授权会话",
			data:     `{"user_id":7,"consent_id":"abc","client_name":"Grafana"}`,
			wantInfo: &domain.ConsentInfo{UserID: 7, ConsentID: "abc", ClientName: "Grafana"},
		},
		{
			name:    "过期会话",
			wantErr: errs.ErrInvalidAuthRequest,
		},
		{
			name:    "其他用户的会话与过期会话返回相同错误",
			data:    `{"user_id":8}`,
			wantErr: errs.ErrInvalidAuthRequest,
		},
		{
			name:    "依赖超时保留错误链",
			loadErr: context.DeadlineExceeded,
			wantErr: context.DeadlineExceeded,
		},
		{
			name:    "请求取消保留错误链",
			loadErr: context.Canceled,
			wantErr: context.Canceled,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			load := func(_ context.Context, key string) ([]byte, error) {
				require.Equal(t, "7:abc", key)
				return []byte(tc.data), tc.loadErr
			}

			info, err := readConsent(t.Context(), "abc", 7, load)

			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.wantInfo, info)
		})
	}
}

func TestReadConsent_InvalidIdentitySkipsCache(t *testing.T) {
	testCases := []struct {
		name      string
		userID    int64
		consentID string
	}{
		{name: "未登录", consentID: "abc"},
		{name: "无效用户编号", userID: -1, consentID: "abc"},
		{name: "缺少授权编号", userID: 7},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			load := func(context.Context, string) ([]byte, error) {
				t.Fatal("无效请求不应访问缓存")
				return nil, nil
			}

			info, err := readConsent(t.Context(), tc.consentID, tc.userID, load)

			require.ErrorIs(t, err, errs.ErrInvalidAuthRequest)
			require.Nil(t, info)
		})
	}
}
