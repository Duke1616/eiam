package sessionx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ecodeclub/ginx"
	"github.com/ecodeclub/ginx/gctx"
	"github.com/ecodeclub/ginx/session"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubSession struct {
	session.Session
	claims    session.Claims
	destroyed bool
}

func (s *stubSession) Destroy(_ context.Context) error {
	s.destroyed = true
	return nil
}

func (s *stubSession) Claims() session.Claims { return s.claims }

type stubProvider struct {
	session.Provider
	destroyFn func(ctx *gctx.Context) error
	renewFn   func(ctx *gctx.Context) error
	getFn     func(ctx *gctx.Context) (session.Session, error)
	newFn     func(ctx *gctx.Context, uid int64, jwtData map[string]string, sessData map[string]any) (session.Session, error)
}

func (s *stubProvider) NewSession(ctx *gctx.Context, uid int64, jwtData map[string]string, sessData map[string]any) (session.Session, error) {
	if s.newFn != nil {
		return s.newFn(ctx, uid, jwtData, sessData)
	}
	return nil, nil
}

func (s *stubProvider) Get(ctx *gctx.Context) (session.Session, error) {
	if s.getFn != nil {
		return s.getFn(ctx)
	}
	return nil, nil
}

func (s *stubProvider) Destroy(ctx *gctx.Context) error {
	if s.destroyFn != nil {
		return s.destroyFn(ctx)
	}
	return nil
}

func (s *stubProvider) RenewAccessToken(ctx *gctx.Context) error {
	return s.renewFn(ctx)
}

type stubTracker struct {
	tracked    []string
	revoked    []string
	revokedAll []int64
	alive      bool
	err        error
}

func (s *stubTracker) Track(_ context.Context, _ int64, ssid string) error {
	if s.err != nil {
		return s.err
	}
	s.tracked = append(s.tracked, ssid)
	return nil
}

func (s *stubTracker) Revoke(_ context.Context, _ int64, ssid string) error {
	if s.err != nil {
		return s.err
	}
	s.revoked = append(s.revoked, ssid)
	return nil
}

func (s *stubTracker) RevokeAll(_ context.Context, uid int64) error {
	if s.err != nil {
		return s.err
	}
	s.revokedAll = append(s.revokedAll, uid)
	return nil
}

func (s *stubTracker) Extend(context.Context, int64, string) (bool, error) { return true, nil }

func (s *stubTracker) Alive(_ context.Context, _ int64, _ string) (bool, error) {
	return s.alive, s.err
}

func useTracker(t *testing.T, tracker Tracker) {
	t.Helper()
	previous := DefaultTracker()
	SetDefaultTracker(tracker)
	SetVersionLookup(func(context.Context, int64) (int64, error) { return 0, nil })
	t.Cleanup(func() {
		SetDefaultTracker(previous)
		SetVersionLookup(nil)
	})
}

func newGinxContext(t *testing.T) *ginx.Context {
	t.Helper()
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest(http.MethodGet, "/logout", nil)
	return &ginx.Context{Context: c}
}

func TestDestroy_NilContext(t *testing.T) {
	assert.NoError(t, Destroy(nil))
	assert.NoError(t, DestroyGin(nil))
}

func TestDestroy(t *testing.T) {
	providerErr := errors.New("provider destroy error")

	testCases := []struct {
		name        string
		provider    *stubProvider
		tracker     *stubTracker
		wantErr     error
		wantRevoked []string
	}{
		{
			name: "销毁成功并吊销索引",
			provider: &stubProvider{
				getFn: func(_ *gctx.Context) (session.Session, error) {
					return &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid-1"}}, nil
				},
			},
			tracker:     &stubTracker{},
			wantRevoked: []string{"ssid-1"},
		},
		{
			name: "Provider 销毁失败时仍吊销索引",
			provider: &stubProvider{
				getFn: func(_ *gctx.Context) (session.Session, error) {
					return &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid-2"}}, nil
				},
				destroyFn: func(_ *gctx.Context) error { return providerErr },
			},
			tracker:     &stubTracker{},
			wantErr:     providerErr,
			wantRevoked: []string{"ssid-2"},
		},
		{
			name: "会话不可取时返回 Provider 错误且不触碰索引",
			provider: &stubProvider{
				getFn:     func(_ *gctx.Context) (session.Session, error) { return nil, errors.New("get session error") },
				destroyFn: func(_ *gctx.Context) error { return providerErr },
			},
			tracker: &stubTracker{},
			wantErr: providerErr,
		},
		{
			name: "索引吊销失败时向上报错",
			provider: &stubProvider{
				getFn: func(_ *gctx.Context) (session.Session, error) {
					return &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid-3"}}, nil
				},
			},
			tracker: &stubTracker{err: errors.New("redis error")},
			wantErr: errors.New("吊销会话索引失败"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session.SetDefaultProvider(tc.provider)
			useTracker(t, tc.tracker)

			err := Destroy(newGinxContext(t))

			if tc.wantErr == nil {
				assert.NoError(t, err)
			} else if errors.Is(tc.wantErr, providerErr) {
				assert.ErrorIs(t, err, providerErr)
			} else {
				assert.ErrorContains(t, err, tc.wantErr.Error())
			}
			assert.Equal(t, tc.wantRevoked, tc.tracker.revoked)
		})
	}
}

func TestDestroyGin_Success(t *testing.T) {
	tracker := &stubTracker{}
	session.SetDefaultProvider(&stubProvider{
		getFn: func(_ *gctx.Context) (session.Session, error) {
			return &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid-gin"}}, nil
		},
	})
	useTracker(t, tracker)

	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request, _ = http.NewRequest(http.MethodGet, "/logout", nil)

	assert.NoError(t, DestroyGin(c))
	assert.Equal(t, []string{"ssid-gin"}, tracker.revoked)
}

func TestIssue(t *testing.T) {
	testCases := []struct {
		name        string
		tracker     *stubTracker
		wantErr     string
		wantTracked []string
	}{
		{
			name:        "签发成功后登记索引",
			tracker:     &stubTracker{},
			wantTracked: []string{"ssid-new"},
		},
		{
			name:    "索引登记失败时签发必须失败",
			tracker: &stubTracker{err: errors.New("redis error")},
			wantErr: "登记会话索引失败",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			session.SetDefaultProvider(&stubProvider{
				newFn: func(_ *gctx.Context, _ int64, _ map[string]string, _ map[string]any) (session.Session, error) {
					return &stubSession{claims: session.Claims{Uid: 9, SSID: "ssid-new"}}, nil
				},
			})
			useTracker(t, tc.tracker)

			_, err := Issue(newGinxContext(t), 9, 0, map[string]string{"username": "duke"}, nil)

			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.wantErr)
			}
			assert.Equal(t, tc.wantTracked, tc.tracker.tracked)
		})
	}
}

func TestIssue_TrackerMissing(t *testing.T) {
	session.SetDefaultProvider(&stubProvider{
		newFn: func(_ *gctx.Context, _ int64, _ map[string]string, _ map[string]any) (session.Session, error) {
			return &stubSession{claims: session.Claims{Uid: 9, SSID: "ssid-new"}}, nil
		},
	})
	useTracker(t, nil)

	_, err := Issue(newGinxContext(t), 9, 0, nil, nil)
	assert.ErrorIs(t, err, errTrackerMissing)
}

func TestRevokeAll(t *testing.T) {
	tracker := &stubTracker{}
	useTracker(t, tracker)

	require.NoError(t, RevokeAll(context.Background(), 11))
	assert.Equal(t, []int64{11}, tracker.revokedAll)
}

func TestCheckAlive(t *testing.T) {
	testCases := []struct {
		name       string
		withSess   bool
		tracker    *stubTracker
		wantStatus int
	}{
		{name: "索引命中放行", withSess: true, tracker: &stubTracker{alive: true}, wantStatus: http.StatusOK},
		{name: "索引未命中拦截", withSess: true, tracker: &stubTracker{}, wantStatus: http.StatusUnauthorized},
		{name: "索引异常按失效拦截", withSess: true, tracker: &stubTracker{alive: true, err: errors.New("redis error")}, wantStatus: http.StatusUnauthorized},
		{name: "缺失会话拦截", tracker: &stubTracker{alive: true}, wantStatus: http.StatusUnauthorized},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			useTracker(t, tc.tracker)

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request, _ = http.NewRequest(http.MethodGet, "/profile", nil)
			if tc.withSess {
				c.Set(session.CtxSessionKey, &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid-1", Data: map[string]string{"version": "0"}}})
			}

			CheckAlive()(c)

			assert.Equal(t, tc.wantStatus, w.Code)
			assert.Equal(t, tc.wantStatus == http.StatusOK, !c.IsAborted())
		})
	}
}

func TestIsAliveChecksAccountVersion(t *testing.T) {
	testCases := []struct {
		name           string
		currentVersion int64
		lookupErr      error
		wantAlive      bool
	}{
		{name: "当前版本放行", currentVersion: 1, wantAlive: true},
		{name: "重新启用后拒绝旧版本", currentVersion: 2},
		{name: "索引仍有效时拒绝停用账号", currentVersion: 1, lookupErr: errors.New("停用")},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			useTracker(t, &stubTracker{alive: true})
			SetVersionLookup(func(context.Context, int64) (int64, error) {
				return tc.currentVersion, tc.lookupErr
			})
			t.Cleanup(func() { SetVersionLookup(nil) })
			sess := &stubSession{claims: session.Claims{
				Uid: 7, SSID: "ssid-1", Data: map[string]string{"version": "1"},
			}}
			assert.Equal(t, tc.wantAlive, IsAlive(context.Background(), sess))
		})
	}
}

func TestIsAliveRejectsInvalidVersion(t *testing.T) {
	useTracker(t, &stubTracker{alive: true})
	for _, raw := range []string{"", "-1", "invalid"} {
		t.Run(raw, func(t *testing.T) {
			sess := &stubSession{claims: session.Claims{
				Uid: 7, SSID: "ssid", Data: map[string]string{"version": raw},
			}}
			assert.False(t, IsAlive(context.Background(), sess))
		})
	}
	sess := &stubSession{claims: session.Claims{Uid: 7, SSID: "ssid"}}
	assert.False(t, IsAlive(context.Background(), sess))
	SetVersionLookup(nil)
	sess.claims.Data = map[string]string{"version": "0"}
	assert.False(t, IsAlive(context.Background(), sess))
}

func TestAuthenticateChecksRevocationBeforeRenewal(t *testing.T) {
	testCases := []struct {
		name       string
		alive      bool
		wantStatus int
	}{
		{"有效会话续期", true, http.StatusOK},
		{"已撤销会话拒绝续期", false, http.StatusUnauthorized},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			useTracker(t, &stubTracker{alive: tc.alive})
			renewed := false
			provider := &stubProvider{
				getFn: func(*gctx.Context) (session.Session, error) {
					return &stubSession{claims: session.Claims{Uid: 7, SSID: "session", Data: map[string]string{"version": "0"}, Expiration: time.Now().Add(time.Minute).UnixMilli()}}, nil
				},
				renewFn: func(*gctx.Context) error { renewed = true; return nil },
			}
			router := gin.New()
			router.GET("/", Authenticate(provider, 30*time.Minute), func(c *gin.Context) { c.Status(http.StatusOK) })
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/", nil))
			require.Equal(t, tc.wantStatus, resp.Code)
			require.Equal(t, tc.alive, renewed)
		})
	}
}

func TestAuthenticateDistinguishesInfraErrorFromUnauthorized(t *testing.T) {
	testCases := []struct {
		name       string
		lookupErr  error
		wantStatus int
	}{
		{
			name:       "账号停用或不存在返回401",
			lookupErr:  ErrAccountUnavailable,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "DB或Redis瞬时查询失败返回503不误踢用户",
			lookupErr:  errors.New("dial tcp: i/o timeout"),
			wantStatus: http.StatusServiceUnavailable,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			useTracker(t, &stubTracker{alive: true})
			SetVersionLookup(func(context.Context, int64) (int64, error) {
				return 0, tc.lookupErr
			})
			t.Cleanup(func() { SetVersionLookup(nil) })

			provider := &stubProvider{
				getFn: func(*gctx.Context) (session.Session, error) {
					return &stubSession{claims: session.Claims{
						Uid:        7,
						SSID:       "session",
						Data:       map[string]string{"version": "0"},
						Expiration: time.Now().Add(time.Hour).UnixMilli(),
					}}, nil
				},
			}
			router := gin.New()
			router.GET("/", Authenticate(provider, 30*time.Minute), func(c *gin.Context) { c.Status(http.StatusOK) })
			resp := httptest.NewRecorder()
			router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/", nil))
			require.Equal(t, tc.wantStatus, resp.Code)
		})
	}
}
