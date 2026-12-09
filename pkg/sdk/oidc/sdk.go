// Package oidc 提供第三方项目接入 EIAM 的 OIDC SDK。
// 封装登录、session 管理、token 自动刷新等通用逻辑。
package oidc

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/ecodeclub/ginx/session"
	"github.com/redis/go-redis/v9"
)

// Config SDK 配置。
type Config struct {
	IssuerURL         string        // EIAM 地址
	ClientID          string        // OAuth2 客户端 ID
	ClientSecret      string        // OAuth2 客户端密钥
	RedirectURL       string        // 回调地址
	SessionSigningKey string        // 会话签名密钥，至少 32 字节
	SessionExpiration time.Duration // Session 过期时间（默认 7 天）
	TokenCarrier      string        // Token 载体：cookie 或 header（默认 cookie）
	CookieName        string        // Cookie 名称（默认 eiam_session）
	CookieDomain      string        // Cookie 域名（留空为 Host-only）
	CookieSecure      bool          // HTTPS 回调自动启用，也可显式开启
}

// SDK EIAM OIDC 接入 SDK。
type SDK struct {
	cfg      Config
	client   *oidcClient
	sessions *sessionProvider
}

// New 构造 SDK。
func New(cfg Config, store redis.Cmdable) (*SDK, error) {
	if store == nil {
		return nil, errors.New("OIDC SDK 需要 Redis 会话存储")
	}
	if err := cfg.prepare(); err != nil {
		return nil, err
	}

	client := newOIDCClient(cfg)
	sessions := newSessionProvider(client, store, cfg)
	return &SDK{cfg: cfg, client: client, sessions: sessions}, nil
}

// Provider 供接入方读取会话或挂载 ginx 的会话组件。
func (s *SDK) Provider() session.Provider { return s.sessions }

func (c *Config) prepare() error {
	c.applyDefaults()

	issuer, err := url.Parse(c.IssuerURL)
	if err != nil || !validHTTPURL(issuer) {
		return errors.New("OIDC IssuerURL 必须是有效的 HTTP 或 HTTPS 地址")
	}
	callback, err := url.Parse(c.RedirectURL)
	if err != nil || !validHTTPURL(callback) {
		return errors.New("OIDC RedirectURL 必须是有效的 HTTP 或 HTTPS 地址")
	}
	if strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
		return errors.New("OIDC ClientID 和 ClientSecret 不能为空")
	}
	if len(c.SessionSigningKey) < 32 {
		return errors.New("OIDC SessionSigningKey 至少需要 32 字节")
	}
	if c.SessionExpiration < time.Second {
		return errors.New("OIDC SessionExpiration 至少需要一秒")
	}
	if c.TokenCarrier != "cookie" && c.TokenCarrier != "header" {
		return errors.New("OIDC TokenCarrier 必须为 cookie 或 header")
	}

	c.IssuerURL = strings.TrimRight(c.IssuerURL, "/")
	c.CookieSecure = c.CookieSecure || callback.Scheme == "https"
	return nil
}

func (c *Config) applyDefaults() {
	if c.SessionExpiration == 0 {
		c.SessionExpiration = 7 * 24 * time.Hour
	}
	if c.TokenCarrier == "" {
		c.TokenCarrier = "cookie"
	}
	if c.CookieName == "" {
		c.CookieName = "eiam_session"
	}
}

func validHTTPURL(u *url.URL) bool {
	return u.Hostname() != "" && u.User == nil && u.Fragment == "" &&
		(u.Scheme == "http" || u.Scheme == "https")
}
