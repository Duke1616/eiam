package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/ecodeclub/ginx/gctx"
	"github.com/ecodeclub/ginx/session"
	"github.com/ecodeclub/ginx/session/cookie"
	"github.com/ecodeclub/ginx/session/header"
	ginRedis "github.com/ecodeclub/ginx/session/redis"
	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
)

var errInvalidSession = errors.New("会话不存在或已过期")

const (
	accessTokenKey  = "access_token"
	refreshTokenKey = "refresh_token"
	tokenExpiryKey  = "token_expiry"
)

// sessionProvider 在 ginx 的签名校验之外检查 Redis 会话是否仍然有效。
type sessionProvider struct {
	*ginRedis.SessionProvider
	client *oidcClient
	redis  redis.Cmdable
}

func newSessionProvider(client *oidcClient, store redis.Cmdable, cfg Config) *sessionProvider {
	p := ginRedis.NewSessionProvider(store, deriveSessionKey(cfg), cfg.SessionExpiration)
	if cfg.TokenCarrier == "header" {
		p.TokenCarrier = header.NewTokenCarrier()
	} else {
		p.TokenCarrier = &cookie.TokenCarrier{
			Name: cfg.CookieName, Domain: cfg.CookieDomain, Path: "/",
			MaxAge: int(cfg.SessionExpiration.Seconds()), Secure: cfg.CookieSecure, HttpOnly: true,
		}
	}
	return &sessionProvider{SessionProvider: p, client: client, redis: store}
}

// 共享 Redis 的应用使用各自的签名密钥，避免接受彼此的会话。
func deriveSessionKey(cfg Config) string {
	mac := hmac.New(sha256.New, []byte(cfg.SessionSigningKey))
	mac.Write([]byte(cfg.IssuerURL + "\x00" + cfg.ClientID + "\x00" + cfg.RedirectURL))
	return hex.EncodeToString(mac.Sum(nil))
}

func (p *sessionProvider) Get(ctx *gctx.Context) (session.Session, error) {
	sess, err := p.signedSession(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := p.accessToken(ctx.Request.Context(), sess); err != nil {
		return nil, err
	}
	return sess, nil
}

func (p *sessionProvider) signedSession(ctx *gctx.Context) (session.Session, error) {
	sess, err := p.SessionProvider.Get(ctx)
	if err != nil || sess.Claims().Expiration <= time.Now().UnixMilli() {
		return nil, errInvalidSession
	}
	return sess, nil
}

func sessionToken(ctx context.Context, sess session.Session, key string) (string, error) {
	token, err := sess.Get(ctx, key).AsString()
	switch {
	case errors.Is(err, redis.Nil), err == nil && token == "":
		return "", errInvalidSession
	case err != nil:
		return "", fmt.Errorf("读取会话字段 %s 失败: %w", key, err)
	default:
		return token, nil
	}
}

// ginx Redis 会话的储存键以 session: 开头。条件更新避免登出或过期后复活会话。
var updateTokens = redis.NewScript(`
	if redis.call("EXISTS", KEYS[1]) == 0 or redis.call("GET", KEYS[2]) ~= ARGV[1] then
		return 0
	end
	redis.call("HSET", KEYS[1], unpack(ARGV, 2))
	return 1
`)

var unlock = redis.NewScript(`
	if redis.call("GET", KEYS[1]) == ARGV[1] then
		return redis.call("DEL", KEYS[1])
	end
	return 0
`)

func (p *sessionProvider) Destroy(ctx *gctx.Context) error {
	ctx.SetSameSite(http.SameSiteLaxMode)
	sess, err := p.SessionProvider.Get(ctx)
	if err == nil {
		if err := sess.Destroy(ctx.Request.Context()); err != nil {
			return fmt.Errorf("销毁会话失败: %w", err)
		}
	}
	p.TokenCarrier.Clear(ctx)
	return nil
}

// accessToken 对尚未过期的令牌也查询 EIAM，使账号停用能在接入方的下一次请求生效。
func (p *sessionProvider) accessToken(ctx context.Context, sess session.Session) (string, error) {
	if err := p.refreshIfExpired(ctx, sess); err != nil {
		return "", err
	}
	token, err := sessionToken(ctx, sess, accessTokenKey)
	if err != nil {
		return "", err
	}
	identity, err := p.client.userInfo(ctx, token)
	if err != nil {
		return "", err
	}
	claims := sess.Claims()
	tenantID, _ := claims.Get("tenant_id").AsInt64()
	if claims.Uid <= 0 || tenantID <= 0 || identity.Subject != strconv.FormatInt(claims.Uid, 10) || identity.TenantID != tenantID {
		return "", errInvalidSession
	}
	return token, nil
}

func (p *sessionProvider) RenewAccessToken(c *gctx.Context) error {
	_, err := p.Get(c)
	return err
}

func (p *sessionProvider) refreshIfExpired(ctx context.Context, sess session.Session) error {
	expired, err := tokenExpired(ctx, sess)
	if err != nil || !expired {
		return err
	}
	return p.refresh(ctx, sess)
}

func tokenExpired(ctx context.Context, sess session.Session) (bool, error) {
	expiry, err := sess.Get(ctx, tokenExpiryKey).AsInt64()
	if errors.Is(err, redis.Nil) {
		return false, errInvalidSession
	}
	if err != nil {
		return false, fmt.Errorf("读取令牌有效期失败: %w", err)
	}
	return expiry > 0 && time.Now().Unix() >= expiry, nil
}

func expiryUnix(token *oauth2.Token) int64 {
	if token.Expiry.IsZero() {
		return 0
	}
	return token.Expiry.Unix()
}

func (p *sessionProvider) refresh(ctx context.Context, sess session.Session) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	key := "session:" + sess.Claims().SSID
	lockKey := "eiam:oidc:refresh:{" + key + "}"
	owner := rand.Text()

	// EIAM 会轮转刷新令牌。同一个会话在多个副本上也只能同时刷新一次。
	for {
		locked, err := p.redis.SetNX(ctx, lockKey, owner, 15*time.Second).Result()
		if err != nil {
			return fmt.Errorf("锁定会话刷新失败: %w", err)
		}
		if locked {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("等待会话刷新失败: %w", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = unlock.Run(cleanup, p.redis, []string{lockKey}, owner).Err()
	}()

	// 等锁期间，其他请求可能已经轮转了凭据。
	expired, err := tokenExpired(ctx, sess)
	if err != nil || !expired {
		return err
	}
	rt, err := sessionToken(ctx, sess, refreshTokenKey)
	if err != nil {
		return err
	}
	tok, err := p.client.refresh(ctx, rt)
	if err != nil {
		return err
	}
	if tok.RefreshToken != "" {
		rt = tok.RefreshToken
	}
	updated, err := updateTokens.Run(ctx, p.redis, []string{key, lockKey}, owner,
		accessTokenKey, tok.AccessToken,
		refreshTokenKey, rt,
		tokenExpiryKey, expiryUnix(tok),
	).Int()
	if err != nil {
		return fmt.Errorf("保存刷新凭据失败: %w", err)
	}
	if updated == 0 {
		return errInvalidSession
	}
	return nil
}
