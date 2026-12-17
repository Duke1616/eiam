package sessionx

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Tracker 会话活跃索引。
// ginx 的登录校验只验 JWT 签名、从不回查存储，因此销毁 Redis 会话并不能让已签发的 token 失效。
// 这里用 UID 到 SSID 的索引撤销单个会话，账号停用通过持久化凭据版本撤销旧会话。
type Tracker interface {
	// Track 登记一个新建会话
	Track(ctx context.Context, uid int64, ssid string) error
	// Extend 延长仍活跃的会话索引，已吊销的会话保持失效。
	Extend(ctx context.Context, uid int64, ssid string) (bool, error)
	// Revoke 吊销指定会话
	Revoke(ctx context.Context, uid int64, ssid string) error
	// RevokeAll 吊销该用户的全部会话
	RevokeAll(ctx context.Context, uid int64) error
	// Alive 判断会话是否仍然有效
	Alive(ctx context.Context, uid int64, ssid string) (bool, error)
}

type redisTracker struct {
	client redis.Cmdable
	ttl    time.Duration
}

// NewRedisTracker 基于 Redis 构建会话活跃索引，ttl 应与会话有效期保持一致
func NewRedisTracker(client redis.Cmdable, ttl time.Duration) Tracker {
	return &redisTracker{client: client, ttl: ttl}
}

func (t *redisTracker) key(uid int64) string {
	return fmt.Sprintf("eiam:user:sessions:%d", uid)
}

func (t *redisTracker) Track(ctx context.Context, uid int64, ssid string) error {
	key := t.key(uid)
	pipe := t.client.Pipeline()
	pipe.SAdd(ctx, key, ssid)
	// 每次登记都顺延过期，保证索引不会先于会话本身消失
	pipe.Expire(ctx, key, t.ttl)
	_, err := pipe.Exec(ctx)
	return err
}

var extendTrackedSession = redis.NewScript(`
 if redis.call("SISMEMBER", KEYS[1], ARGV[1]) == 0 then
  return 0
 end
 return redis.call("PEXPIRE", KEYS[1], ARGV[2])
`)

func (t *redisTracker) Extend(ctx context.Context, uid int64, ssid string) (bool, error) {
	result, err := extendTrackedSession.Run(ctx, t.client, []string{t.key(uid)}, ssid, t.ttl.Milliseconds()).Int()
	return result == 1, err
}

func (t *redisTracker) Revoke(ctx context.Context, uid int64, ssid string) error {
	return t.client.SRem(ctx, t.key(uid), ssid).Err()
}

func (t *redisTracker) RevokeAll(ctx context.Context, uid int64) error {
	return t.client.Del(ctx, t.key(uid)).Err()
}

func (t *redisTracker) Alive(ctx context.Context, uid int64, ssid string) (bool, error) {
	return t.client.SIsMember(ctx, t.key(uid), ssid).Result()
}

var (
	trackerMu      sync.RWMutex
	defaultTracker Tracker
	versionLookup  func(context.Context, int64) (int64, error)
)

// SetDefaultTracker 装配全局默认会话索引，须在服务启动阶段调用
func SetDefaultTracker(t Tracker) {
	trackerMu.Lock()
	defer trackerMu.Unlock()
	defaultTracker = t
}

// DefaultTracker 获取全局默认会话索引，未装配时返回 nil
func DefaultTracker() Tracker {
	trackerMu.RLock()
	defer trackerMu.RUnlock()
	return defaultTracker
}

// SetVersionLookup 由应用注入账号状态与凭据版本校验。
func SetVersionLookup(lookup func(context.Context, int64) (int64, error)) {
	trackerMu.Lock()
	defer trackerMu.Unlock()
	versionLookup = lookup
}

// currentVersion 在查询器未装配时显式失败，避免将配置错误视为旧版凭据。
func currentVersion(ctx context.Context, uid int64) (int64, error) {
	trackerMu.RLock()
	lookup := versionLookup
	trackerMu.RUnlock()
	if lookup == nil {
		return 0, errCredentialLookupMissing
	}
	return lookup(ctx, uid)
}
