package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/samber/lo"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/redis/go-redis/v9"
)

// IRoleCache 角色元数据与内联权限策略的专属缓存接口
//
//go:generate mockgen -package=cachemocks -destination=./mocks/role.mock.go github.com/Duke1616/eiam/internal/repository/cache IRoleCache
type IRoleCache interface {
	Snapshot(ctx context.Context, tid int64) (IRoleCache, error)
	// GetRoleByCode 获取指定租户下的单条角色详情；hit 为 true 表示命中缓存
	GetRoleByCode(ctx context.Context, tid int64, code string) (domain.Role, bool, error)
	// SetRoleByCode 缓存指定租户下的单条角色详情
	SetRoleByCode(ctx context.Context, tid int64, code string, role domain.Role) error
	// DeleteRoleByCode 驱逐单条角色详情缓存
	DeleteRoleByCode(ctx context.Context, tid int64, code string) error
	// DeleteRolesByCodes 批量驱逐角色详情缓存
	DeleteRolesByCodes(ctx context.Context, tid int64, codes []string) error

	// GetRolesByCodes 批量获取角色详情；返回命中字典与未命中代码切片
	GetRolesByCodes(ctx context.Context, tid int64, codes []string) (map[string]domain.Role, []string, error)
	// SetRoles 批量回写角色详情缓存 (基于 Pipeline)
	SetRoles(ctx context.Context, tid int64, roles []domain.Role) error
}

type roleCache struct {
	generation  string
	snapshotKey string
	entity      *EntityCache[domain.Role]
}

// NewRoleCache 创建角色仓储缓存实例
func NewRoleCache(client redis.Cmdable) IRoleCache {
	return &roleCache{
		entity: NewEntityCache[domain.Role](
			client,
			"role:detail",
			30*time.Minute,
			func(r domain.Role) string { return r.Code },
		),
	}
}

func generationKey(tid int64) string { return fmt.Sprintf("eiam:role:generation:%d", tid) }

// 每次读库前捕获版本。任何角色变更都会阻止同租户在途的旧查询回填。
func (c *roleCache) Snapshot(ctx context.Context, tid int64) (IRoleCache, error) {
	snapshot := *c
	snapshot.snapshotKey = generationKey(tid)
	version, err := c.entity.client.Get(ctx, snapshot.snapshotKey).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("获取角色缓存版本: %w", err)
	}
	snapshot.generation = version
	return &snapshot, nil
}

func (c *roleCache) GetRoleByCode(ctx context.Context, tid int64, code string) (domain.Role, bool, error) {
	role, hit, err := c.entity.Get(ctx, tid, code)
	if err != nil || !hit || role.TenantID != tid {
		return domain.Role{}, false, err
	}
	return role, true, nil
}

func (c *roleCache) SetRoleByCode(ctx context.Context, tid int64, code string, role domain.Role) error {
	if code != role.Code {
		return fmt.Errorf("角色缓存编码不一致")
	}
	return c.SetRoles(ctx, tid, []domain.Role{role})
}

func (c *roleCache) DeleteRoleByCode(ctx context.Context, tid int64, code string) error {
	return c.DeleteRolesByCodes(ctx, tid, []string{code})
}

func (c *roleCache) DeleteRolesByCodes(ctx context.Context, tid int64, codes []string) error {
	if len(codes) == 0 {
		return nil
	}
	keys := make([]string, 0, len(codes))
	for _, code := range codes {
		keys = append(keys, c.entity.Key(tid, code))
	}
	return invalidateKeys(ctx, c.entity.client, generationKey(tid), keys)
}

func (c *roleCache) GetRolesByCodes(ctx context.Context, tid int64, codes []string) (map[string]domain.Role, []string, error) {
	hits, misses, err := c.entity.GetMulti(ctx, tid, codes)
	// 旧版本曾缓存共享角色的副本。忽略这些副本，保证后续更新只需驱逐归属租户的条目。
	for code, role := range hits {
		if role.TenantID != tid {
			delete(hits, code)
			misses = append(misses, code)
		}
	}
	return hits, misses, err
}

func (c *roleCache) SetRoles(ctx context.Context, tid int64, roles []domain.Role) error {
	if c.snapshotKey != generationKey(tid) {
		return fmt.Errorf("缺少角色缓存版本")
	}
	return c.entity.fillVersioned(ctx, tid, c.snapshotKey, c.generation, lo.Filter(roles, func(role domain.Role, _ int) bool { return role.TenantID == tid }))
}
