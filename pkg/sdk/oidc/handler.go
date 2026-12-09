package oidc

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/ecodeclub/ginx/gctx"
	"github.com/gin-gonic/gin"
	"golang.org/x/oauth2"
)

const (
	stateCookie       = "state"
	nextCookie        = "next"
	verifierCookie    = "pkce"
	loginCookieMaxAge = int(5 * time.Minute / time.Second)
)

// Routes 注册公开路由（登录/回调/登出）。
func (s *SDK) Routes(engine *gin.Engine) {
	g := engine.Group("/api/auth")
	g.GET("/login", s.login)
	g.GET("/callback", s.callback)
	g.GET("/logout", s.logout)
}

// SetupRoutes 同时注册登录入口和受会话保护的身份查询。
func (s *SDK) SetupRoutes(engine *gin.Engine) {
	s.Routes(engine)
	engine.GET("/api/auth/me", s.Middleware(), s.me)
}

func (s *SDK) login(c *gin.Context) {
	state := rand.Text()
	verifier := oauth2.GenerateVerifier()
	s.setCookie(c, verifierCookie, verifier, loginCookieMaxAge)
	s.setCookie(c, stateCookie, state, loginCookieMaxAge)
	s.setCookie(c, nextCookie, url.QueryEscape(safeNext(c.Query("next"))), loginCookieMaxAge)
	c.Redirect(http.StatusFound, s.client.authURL(state, verifier))
}

func (s *SDK) callback(c *gin.Context) {
	saved, _ := c.Cookie(s.loginCookieName(stateCookie))
	if saved == "" || saved != c.Query("state") {
		s.fail(c, "state", "登录校验失败或已超时")
		return
	}
	s.setCookie(c, stateCookie, "", -1)

	code := c.Query("code")
	if code == "" {
		s.fail(c, "code", "未携带授权码")
		return
	}

	verifier, err := c.Cookie(s.loginCookieName(verifierCookie))
	s.setCookie(c, verifierCookie, "", -1)
	if err != nil || verifier == "" {
		s.fail(c, "state", "登录校验失败或已超时")
		return
	}
	token, err := s.client.exchange(c.Request.Context(), code, verifier)
	if err != nil {
		s.fail(c, "exchange", "交换凭据失败")
		return
	}

	user, err := s.client.userInfo(c.Request.Context(), token.AccessToken)
	if err != nil {
		s.fail(c, "exchange", "获取身份信息失败")
		return
	}

	uid, err := strconv.ParseInt(user.Subject, 10, 64)
	if err != nil || uid <= 0 || user.TenantID <= 0 || user.Username == "" {
		s.fail(c, "identity", "EIAM 返回的身份不完整")
		return
	}
	c.SetSameSite(http.SameSiteLaxMode)
	ctx := &gctx.Context{Context: c}
	_, err = s.sessions.NewSession(ctx, uid,
		map[string]string{
			"username": user.Username, "name": user.Name, "tenant_id": strconv.FormatInt(user.TenantID, 10),
		},
		map[string]any{
			accessTokenKey: token.AccessToken, refreshTokenKey: token.RefreshToken, tokenExpiryKey: expiryUnix(token),
		},
	)
	if err != nil {
		s.sessions.TokenCarrier.Clear(ctx)
		s.fail(c, "session", "生成会话失败")
		return
	}

	next, _ := c.Cookie(s.loginCookieName(nextCookie))
	s.setCookie(c, nextCookie, "", -1)
	c.Redirect(http.StatusFound, safeNext(next))
}

func (s *SDK) logout(c *gin.Context) {
	if err := s.sessions.Destroy(&gctx.Context{Context: c}); err != nil {
		rejectSession(c, err)
		return
	}
	c.Redirect(http.StatusFound, "/login?logged_out=1")
}

func (s *SDK) me(c *gin.Context) {
	ctx := c.Request.Context()
	c.JSON(http.StatusOK, gin.H{"code": 0, "data": gin.H{
		"uid": ctxutil.GetUserID(ctx), "username": ctxutil.GetUsername(ctx),
		"tenant_id": ctxutil.GetTenantID(ctx),
	}})
}

func (s *SDK) fail(c *gin.Context, code, msg string) {
	c.Redirect(http.StatusFound, "/login?err="+url.QueryEscape(code)+"&msg="+url.QueryEscape(msg))
}

func (s *SDK) loginCookieName(suffix string) string {
	return s.cfg.CookieName + "_" + suffix
}

func (s *SDK) setCookie(c *gin.Context, suffix, value string, maxAge int) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     s.loginCookieName(suffix),
		Value:    value,
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func safeNext(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) ||
		strings.ContainsAny(raw, "\r\n\t") {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host != "" || strings.HasPrefix(u.Path, "//") || strings.Contains(u.Path, `\`) {
		return "/"
	}
	return raw
}
