package permission

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	permissionmocks "github.com/Duke1616/eiam/internal/service/permission/mocks"
	tokensvc "github.com/Duke1616/eiam/internal/service/token"
	testmocks "github.com/Duke1616/eiam/internal/test/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/Duke1616/eiam/pkg/sessionx"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type stubTokenSvc struct {
	tokens map[string]domain.PersonalToken
}

func (s *stubTokenSvc) Create(context.Context, tokensvc.CreatePersonalTokenReq) (domain.PersonalToken, error) {
	return domain.PersonalToken{}, nil
}
func (s *stubTokenSvc) ListMine(context.Context, int64) ([]domain.PersonalToken, error) {
	return nil, nil
}
func (s *stubTokenSvc) UpdateStatus(context.Context, int64, int64, domain.Status) error {
	return nil
}
func (s *stubTokenSvc) Delete(context.Context, int64, int64) error {
	return nil
}
func (s *stubTokenSvc) Verify(_ context.Context, rawToken string) (domain.PersonalToken, error) {
	pt, ok := s.tokens[rawToken]
	if !ok {
		return domain.PersonalToken{}, errs.ErrPersonalTokenNotFound
	}
	return pt, nil
}

type stubAuditMatcher struct{}

func (s *stubAuditMatcher) ShouldAuditMethod(method string) bool { return method == http.MethodPost }
func (s *stubAuditMatcher) IsIgnoredPath(string) bool            { return false }
func (s *stubAuditMatcher) IsIgnoredAction(string) bool          { return false }

func TestHandler_CheckLoginAndPolicyWithPersonalToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockPermSvc := permissionmocks.NewMockIPermissionService(ctrl)
	tokenSvc := &stubTokenSvc{
		tokens: map[string]domain.PersonalToken{
			"eiam_pat_demo_secret": {
				ID:       1,
				TenantID: 1001,
				UserID:   42,
				Username: "zhangsan",
				Status:   domain.StatusActive,
			},
		},
	}

	h := NewHandler(mockPermSvc, tokenSvc, &stubAuditMatcher{})

	t.Run("CheckLogin 识别 X-Eiam-Token 并返回租户与用户", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/permission/check_login", nil)
		c.Request.Header.Set("X-Eiam-Token", "eiam_pat_demo_secret")

		res, err := h.CheckLogin(&ginx.Context{Context: c})
		require.NoError(t, err)
		assert.Equal(t, 0, res.Code)

		data, ok := res.Data.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, int64(42), data["uid"])
		assert.Equal(t, "1001", data["tenant_id"])
		assert.Equal(t, "zhangsan", data["username"])
	})

	t.Run("CheckLogin 无效 X-Eiam-Token 返回未认证", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/permission/check_login", nil)
		c.Request.Header.Set("X-Eiam-Token", "eiam_pat_invalid")

		res, err := h.CheckLogin(&ginx.Context{Context: c})
		require.ErrorIs(t, err, errs.ErrPersonalTokenNotFound)
		assert.Equal(t, ErrUnauthenticated.Code, res.Code)
	})

	t.Run("CheckPolicy 识别 X-Eiam-Token 并按用户与租户执行 PBAC 鉴权", func(t *testing.T) {
		mockPermSvc.EXPECT().
			CheckAPIDecision(gomock.Any(), "zhangsan", "etask", "POST", "/api/tickets", false).
			DoAndReturn(func(ctx context.Context, username, service, method, path string, requireBinding bool) (pbac.Decision, error) {
				assert.Equal(t, int64(1001), ctxutil.GetTenantID(ctx).Int64())
				assert.Equal(t, int64(42), ctxutil.GetUserID(ctx).Int64())
				return pbac.Decision{Allowed: true}, nil
			})

		body, _ := json.Marshal(CheckPolicyReq{
			Service: "etask",
			Method:  "POST",
			Path:    "/api/tickets",
		})
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/permission/check_policy", bytes.NewReader(body))
		c.Request.Header.Set("X-Eiam-Token", "eiam_pat_demo_secret")

		res, err := h.CheckPolicy(&ginx.Context{Context: c}, CheckPolicyReq{
			IncludeIdentity: true,
			Service:         "etask",
			Method:          "POST",
			Path:            "/api/tickets",
		})
		require.NoError(t, err)
		assert.Equal(t, 0, res.Code)

		resp, ok := res.Data.(CheckPolicyResp)
		require.True(t, ok)
		assert.True(t, resp.Allowed)
		assert.True(t, resp.Audit)
		assert.Equal(t, &VerifiedIdentity{UID: 42, TenantID: "1001", Username: "zhangsan"}, resp.Identity)
	})
}

type stubOidcVerifier struct {
	tokens map[string]domain.IDTokenClaims
}

func (s *stubOidcVerifier) VerifyAccessToken(_ context.Context, tokenString string) (domain.IDTokenClaims, error) {
	claims, ok := s.tokens[tokenString]
	if !ok {
		return domain.IDTokenClaims{}, errs.ErrInvalidToken
	}
	return claims, nil
}

func TestHandler_CheckLoginAndPolicyWithOidcToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockPermSvc := permissionmocks.NewMockIPermissionService(ctrl)
	verifier := &stubOidcVerifier{
		tokens: map[string]domain.IDTokenClaims{
			"oidc_jwt_demo": {
				RegisteredClaims:  jwt.RegisteredClaims{Subject: "88"},
				TenantID:          2002,
				PreferredUsername: "luankz",
			},
		},
	}

	h := NewHandler(mockPermSvc, nil, &stubAuditMatcher{}, WithOidcTokenVerifier(verifier))

	t.Run("CheckLogin 识别 Authorization Bearer OIDC AccessToken", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/permission/check_login", nil)
		c.Request.Header.Set("Authorization", "Bearer oidc_jwt_demo")

		res, err := h.CheckLogin(&ginx.Context{Context: c})
		require.NoError(t, err)
		assert.Equal(t, 0, res.Code)

		data, ok := res.Data.(map[string]any)
		require.True(t, ok)
		assert.Equal(t, int64(88), data["uid"])
		assert.Equal(t, "2002", data["tenant_id"])
		assert.Equal(t, "luankz", data["username"])
	})

	t.Run("CheckPolicy 识别 OIDC AccessToken 并按用户与租户鉴权", func(t *testing.T) {
		mockPermSvc.EXPECT().
			CheckAPIDecision(gomock.Any(), "luankz", "headscale", "GET", "/api/v1/policy/detail", true).
			DoAndReturn(func(ctx context.Context, username, service, method, path string, requireBinding bool) (pbac.Decision, error) {
				assert.Equal(t, int64(2002), ctxutil.GetTenantID(ctx).Int64())
				assert.Equal(t, int64(88), ctxutil.GetUserID(ctx).Int64())
				return pbac.Decision{Allowed: true}, nil
			})

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/api/permission/check_policy", nil)
		c.Request.Header.Set("Authorization", "Bearer oidc_jwt_demo")

		res, err := h.CheckPolicy(&ginx.Context{Context: c}, CheckPolicyReq{
			Service:        "headscale",
			Method:         "GET",
			Path:           "/api/v1/policy/detail",
			RequireBinding: true,
		})
		require.NoError(t, err)
		assert.Equal(t, 0, res.Code)

		resp, ok := res.Data.(CheckPolicyResp)
		require.True(t, ok)
		assert.True(t, resp.Allowed)
	})
}

type revokedSessionTracker struct {
	sessionx.Tracker
}

func (revokedSessionTracker) Alive(context.Context, int64, string) (bool, error) {
	return false, nil
}

func TestPublicPermissionRoutesRejectRevokedSession(t *testing.T) {
	previousTracker := sessionx.DefaultTracker()
	previousProvider := session.DefaultProvider()
	t.Cleanup(func() {
		sessionx.SetDefaultTracker(previousTracker)
		session.SetDefaultProvider(previousProvider)
	})
	provider := testmocks.NewMockProvider(gomock.NewController(t))
	sess := session.NewMemorySession(session.Claims{Uid: 7, SSID: "revoked"})
	provider.EXPECT().Get(gomock.Any()).Return(sess, nil).Times(2)
	session.SetDefaultProvider(provider)
	sessionx.SetDefaultTracker(revokedSessionTracker{})

	router := gin.New()
	capability.Mount(router, capability.MountOptions{}, func(r *capability.Routes) {
		r.MountHandlers(NewHandler(nil, nil, nil))
	})
	for _, tc := range []struct{ path, body string }{
		{"/api/permission/check_login", ""},
		{"/api/permission/check_policy", `{"service":"iam","method":"GET","path":"/api/user"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, req)
			var result ginx.Result
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &result))
			assert.Equal(t, ErrUnauthenticated.Code, result.Code)
		})
	}
}
