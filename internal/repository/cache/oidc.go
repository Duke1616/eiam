package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	authCodePrefix          = "eiam:idp:code:"
	consentPrefix           = "eiam:idp:consent:"
	refreshTokenPrefix      = "eiam:idp:refresh_token:"
	userRefreshTokensPrefix = "eiam:idp:user_tokens:"
	revokedTokenPrefix      = "eiam:idp:revoked:"
	clusterSigningKeyPrefix = "eiam:idp:cluster_signing_key:"
	oauthClientPrefix       = "eiam:idp:oauth_client:"
	authCodeTTL             = 5 * time.Minute
	consentTTL              = 10 * time.Minute
	refreshTokenTTL         = 30 * 24 * time.Hour
	oauthClientTTL          = 1 * time.Hour
)

// IOidcCache OIDC 认证状态与元数据缓存接口
//
//go:generate mockgen -package=cachemocks -destination=./mocks/oidc.mock.go github.com/Duke1616/eiam/internal/repository/cache IOidcCache
type IOidcCache interface {
	// SaveAuthCodeContext 缓存授权码会话数据 (包含用户ID、客户端ID、Scope等)
	SaveAuthCodeContext(ctx context.Context, code string, data []byte) error
	// GetAndDelAuthCodeContext 原子获取并删除授权码数据，防止重放
	GetAndDelAuthCodeContext(ctx context.Context, code string) ([]byte, error)
	// SaveConsentContext 缓存待授权确认会话数据 (Consent)
	SaveConsentContext(ctx context.Context, consentID string, data []byte) error
	// GetConsentContext 获取待确认授权数据 (只读不删)
	GetConsentContext(ctx context.Context, consentID string) ([]byte, error)
	// GetAndDelConsentContext 获取并删除待确认授权数据
	GetAndDelConsentContext(ctx context.Context, consentID string) ([]byte, error)
	// SaveRefreshToken 保存 RefreshToken 会话数据
	SaveRefreshToken(ctx context.Context, token string, data []byte) error
	// GetRefreshToken 获取 RefreshToken 会话数据
	GetRefreshToken(ctx context.Context, token string) ([]byte, error)
	// RotateRefreshToken 原子替换旧令牌，返回 false 表示已被消费或吊销。
	RotateRefreshToken(ctx context.Context, userID, oldToken, newToken string, expected, next []byte) (bool, error)
	// DeleteRefreshToken 删除指定的 RefreshToken
	DeleteRefreshToken(ctx context.Context, token string) error
	// RevokeToken 将已吊销的 Token 写入黑名单
	RevokeToken(ctx context.Context, token string, ttl time.Duration) error
	// IsTokenRevoked 检查 Token 是否已被吊销
	IsTokenRevoked(ctx context.Context, token string) (bool, error)
	// TrackUserRefreshToken 记录用户与 RefreshToken 的关联关系
	TrackUserRefreshToken(ctx context.Context, userID, token string) error
	// DeleteUserRefreshTokens 批量清理用户下所有的 RefreshToken
	DeleteUserRefreshTokens(ctx context.Context, userID string) error
	// GetOrSetClusterSigningKey 获取或初始化集群共享的 RSA 签名私钥 PEM
	GetOrSetClusterSigningKey(ctx context.Context, keyID string, generateFn func() (string, error)) (string, error)
	// SaveApplication 缓存应用元数据
	SaveApplication(ctx context.Context, clientID string, data []byte) error
	// GetApplication 获取应用元数据缓存
	GetApplication(ctx context.Context, clientID string) ([]byte, error)
	// DeleteApplication 删除应用元数据缓存
	DeleteApplication(ctx context.Context, clientID string) error
	// Ping 缓存服务连通性检查
	Ping(ctx context.Context) error
}

type oidcCache struct {
	cmd redis.Cmdable
}

// NewOidcCache 实例化 OIDC 缓存仓储组件
func NewOidcCache(cmd redis.Cmdable) IOidcCache {
	return &oidcCache{cmd: cmd}
}

func (c *oidcCache) SaveAuthCodeContext(ctx context.Context, code string, data []byte) error {
	return c.cmd.Set(ctx, authCodePrefix+code, data, authCodeTTL).Err()
}

func (c *oidcCache) GetAndDelAuthCodeContext(ctx context.Context, code string) ([]byte, error) {
	// 使用 Redis 原生 GETDEL 实现原子读取并销毁，彻底根除高并发下的 Code 双花重放
	bytes, err := c.cmd.GetDel(ctx, authCodePrefix+code).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("invalid or expired code")
	}
	return bytes, err
}

func (c *oidcCache) SaveConsentContext(ctx context.Context, consentID string, data []byte) error {
	return c.cmd.Set(ctx, consentPrefix+consentID, data, consentTTL).Err()
}

func (c *oidcCache) GetConsentContext(ctx context.Context, consentID string) ([]byte, error) {
	bytes, err := c.cmd.Get(ctx, consentPrefix+consentID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("invalid or expired consent session")
	}
	return bytes, err
}

func (c *oidcCache) GetAndDelConsentContext(ctx context.Context, consentID string) ([]byte, error) {
	bytes, err := c.cmd.GetDel(ctx, consentPrefix+consentID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("invalid or expired consent session")
	}
	return bytes, err
}

func (c *oidcCache) SaveRefreshToken(ctx context.Context, token string, data []byte) error {
	return c.cmd.Set(ctx, refreshTokenPrefix+token, data, refreshTokenTTL).Err()
}

func (c *oidcCache) GetRefreshToken(ctx context.Context, token string) ([]byte, error) {
	bytes, err := c.cmd.Get(ctx, refreshTokenPrefix+token).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("refresh token not found")
	}
	return bytes, err
}

// 比较客户端已校验的旧会话，避免并发续期覆盖或绕过撤销。
var rotateRefreshToken = redis.NewScript(`
	local old = redis.call("GET", KEYS[1])
	if not old or old ~= ARGV[1] then
		return 0
	end
	local indexType = redis.call("TYPE", KEYS[3]).ok
	if indexType ~= "none" and indexType ~= "set" then
		return redis.error_reply("invalid refresh token index type")
	end
	if not redis.call("SET", KEYS[2], ARGV[2], "PX", ARGV[3], "NX") then
		return redis.error_reply("refresh token already exists")
	end
	redis.call("DEL", KEYS[1])
	redis.call("SADD", KEYS[3], ARGV[5])
	redis.call("SREM", KEYS[3], ARGV[4])
	redis.call("PEXPIRE", KEYS[3], ARGV[3])
	return 1
`)

func (c *oidcCache) RotateRefreshToken(ctx context.Context, userID, oldToken, newToken string, expected, next []byte) (bool, error) {
	keys := []string{refreshTokenPrefix + oldToken, refreshTokenPrefix + newToken, userRefreshTokensPrefix + userID}
	result, err := rotateRefreshToken.Run(ctx, c.cmd, keys, expected, next, refreshTokenTTL.Milliseconds(), oldToken, newToken).Int()
	if err != nil {
		return false, fmt.Errorf("执行刷新令牌轮转: %w", err)
	}
	return result == 1, nil
}

func (c *oidcCache) DeleteRefreshToken(ctx context.Context, token string) error {
	return c.cmd.Del(ctx, refreshTokenPrefix+token).Err()
}

func (c *oidcCache) RevokeToken(ctx context.Context, token string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return c.cmd.Set(ctx, revokedTokenPrefix+token, "1", ttl).Err()
}

func (c *oidcCache) IsTokenRevoked(ctx context.Context, token string) (bool, error) {
	val, err := c.cmd.Get(ctx, revokedTokenPrefix+token).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return val == "1", nil
}

func (c *oidcCache) TrackUserRefreshToken(ctx context.Context, userID, token string) error {
	if userID == "" || token == "" {
		return nil
	}
	key := userRefreshTokensPrefix + userID
	pipe := c.cmd.Pipeline()
	pipe.SAdd(ctx, key, token)
	pipe.Expire(ctx, key, refreshTokenTTL)
	_, err := pipe.Exec(ctx)
	return err
}

func (c *oidcCache) DeleteUserRefreshTokens(ctx context.Context, userID string) error {
	if userID == "" {
		return nil
	}
	key := userRefreshTokensPrefix + userID
	tokens, err := c.cmd.SMembers(ctx, key).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}

	pipe := c.cmd.Pipeline()
	for _, tok := range tokens {
		pipe.Del(ctx, refreshTokenPrefix+tok)
	}
	pipe.Del(ctx, key)
	_, err = pipe.Exec(ctx)
	return err
}

func (c *oidcCache) GetOrSetClusterSigningKey(ctx context.Context, keyID string, generateFn func() (string, error)) (string, error) {
	key := clusterSigningKeyPrefix + keyID
	val, err := c.cmd.Get(ctx, key).Result()
	if err == nil && val != "" {
		return val, nil
	}
	if err != nil && !errors.Is(err, redis.Nil) {
		return "", err
	}

	// 利用分布式锁/SETNX 保证多副本并发初始化时只有单个 Pod 生成并持久化
	pemContent, genErr := generateFn()
	if genErr != nil {
		return "", genErr
	}

	ok, setErr := c.cmd.SetNX(ctx, key, pemContent, 0).Result()
	if setErr != nil {
		return "", setErr
	}
	if !ok {
		// 并发竞争由其他 Pod 写入成功，重新读取获取权威 PEM
		return c.cmd.Get(ctx, key).Result()
	}
	return pemContent, nil
}

func (c *oidcCache) SaveApplication(ctx context.Context, clientID string, data []byte) error {
	return c.cmd.Set(ctx, oauthClientPrefix+clientID, data, oauthClientTTL).Err()
}

func (c *oidcCache) GetApplication(ctx context.Context, clientID string) ([]byte, error) {
	bytes, err := c.cmd.Get(ctx, oauthClientPrefix+clientID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("application cache not found")
	}
	return bytes, err
}

func (c *oidcCache) DeleteApplication(ctx context.Context, clientID string) error {
	return c.cmd.Del(ctx, oauthClientPrefix+clientID).Err()
}

func (c *oidcCache) Ping(ctx context.Context) error {
	return c.cmd.Ping(ctx).Err()
}
