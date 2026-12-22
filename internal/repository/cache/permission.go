package cache

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/redis/go-redis/v9"
)

var (
	//go:embed lua/perm_invalidate_parents.lua
	luaInvalidateParents string
)

// IPermissionCache 权限与物理资源绑定映射缓存接口
//
//go:generate mockgen -package=cachemocks -destination=./mocks/permission.mock.go github.com/Duke1616/eiam/internal/repository/cache IPermissionCache
type IPermissionCache interface {
	// GetCodesByResource 根据物理资源 URN 获取绑定的功能权限码列表；未命中返回 ErrCacheNotFound
	GetCodesByResource(ctx context.Context, resURN string) ([]string, error)
	// SetCodesByResource 缓存资源 URN 对应的权限码映射
	SetCodesByResource(ctx context.Context, resURN string, codes []string) error
	// DeleteCodesByResources 批量清空指定资源 URN 的缓存
	DeleteCodesByResources(ctx context.Context, resURNs []string) error

	// GetParentsByNeeds 获取满足 needs 依赖的父级权限码列表；未命中返回 ErrCacheNotFound
	GetParentsByNeeds(ctx context.Context, codes []string) ([]string, error)
	// SetParentsByNeeds 缓存满足 needs 依赖的父级权限码列表
	SetParentsByNeeds(ctx context.Context, codes []string, parents []string) error

	// GetPermissionsByActions 获取 actions 对应的权限元数据列表；未命中返回 ErrCacheNotFound
	GetPermissionsByActions(ctx context.Context, actions []string) ([]domain.Permission, error)
	// SetPermissionsByActions 缓存 actions 对应的权限元数据列表
	SetPermissionsByActions(ctx context.Context, actions []string, perms []domain.Permission) error

	// GetManifest 获取当前租户的权限清单缓存；未命中返回 ErrCacheNotFound
	GetManifest(ctx context.Context) (domain.PermissionManifest, error)
	// SetManifest 缓存当前租户的权限清单
	SetManifest(ctx context.Context, manifest domain.PermissionManifest) error
	// ClearAllPermissionCaches 管道化原子清空父级拓扑依赖、动作定义以及权限清单等所有权限衍生缓存
	ClearAllPermissionCaches(ctx context.Context) error
}

type permissionCache struct {
	jsonCache
	ttl time.Duration
}

// NewPermissionCache 创建权限仓库缓存实例
func NewPermissionCache(client redis.Cmdable) IPermissionCache {
	return &permissionCache{
		jsonCache: jsonCache{client: client},
		ttl:       2 * time.Hour,
	}
}

func (c *permissionCache) resCodesKey(resURN string) string {
	return fmt.Sprintf("eiam:perm:res_codes:%s", resURN)
}

func (c *permissionCache) GetCodesByResource(ctx context.Context, resURN string) ([]string, error) {
	key := c.resCodesKey(resURN)
	return c.getJSON[[]string](ctx, key)
}

func (c *permissionCache) SetCodesByResource(ctx context.Context, resURN string, codes []string) error {
	data, err := json.Marshal(codes)
	if err != nil {
		return fmt.Errorf("序列化权限映射缓存失败: %w", err)
	}

	key := c.resCodesKey(resURN)
	ttl := jitterTTL(c.ttl)

	return c.client.Set(ctx, key, data, ttl).Err()
}

func (c *permissionCache) DeleteCodesByResources(ctx context.Context, resURNs []string) error {
	if len(resURNs) == 0 {
		return nil
	}

	keys := make([]string, len(resURNs))
	for i, urn := range resURNs {
		keys[i] = c.resCodesKey(urn)
	}

	return c.client.Del(ctx, keys...).Err()
}

func (c *permissionCache) parentsKey(codes []string) string {
	sorted := slices.Clone(codes)
	slices.Sort(sorted)
	return fmt.Sprintf("eiam:perm:parents:%s", strings.Join(sorted, ","))
}

func (c *permissionCache) parentKeysSet() string {
	return "eiam:perm:parent_keys"
}

func (c *permissionCache) GetParentsByNeeds(ctx context.Context, codes []string) ([]string, error) {
	key := c.parentsKey(codes)
	return c.getJSON[[]string](ctx, key)
}

func (c *permissionCache) SetParentsByNeeds(ctx context.Context, codes []string, parents []string) error {
	key := c.parentsKey(codes)
	return c.setIndexedJSON(ctx, key, c.parentKeysSet(), parents, jitterTTL(c.ttl))
}

func (c *permissionCache) actionsKey(actions []string) string {
	sorted := slices.Clone(actions)
	slices.Sort(sorted)
	return fmt.Sprintf("eiam:perm:actions:%s", strings.Join(sorted, ","))
}

func (c *permissionCache) actionKeysSet() string {
	return "eiam:perm:action_keys"
}

func (c *permissionCache) GetPermissionsByActions(ctx context.Context, actions []string) ([]domain.Permission, error) {
	key := c.actionsKey(actions)
	return c.getJSON[[]domain.Permission](ctx, key)
}

func (c *permissionCache) SetPermissionsByActions(ctx context.Context, actions []string, perms []domain.Permission) error {
	key := c.actionsKey(actions)
	return c.setIndexedJSON(ctx, key, c.actionKeysSet(), perms, jitterTTL(c.ttl))
}

// manifestKey 清单内容随租户可见服务而异，键必须带租户维度，否则首个填充者的清单会被其他租户读到
func (c *permissionCache) manifestKey(tid int64) string {
	return fmt.Sprintf("eiam:perm:manifest:%d", tid)
}

func (c *permissionCache) manifestKeysSet() string {
	return "eiam:perm:manifest:keys"
}

func (c *permissionCache) GetManifest(ctx context.Context) (domain.PermissionManifest, error) {
	key := c.manifestKey(ctxutil.GetTenantID(ctx).Int64())
	return c.getJSON[domain.PermissionManifest](ctx, key)
}

func (c *permissionCache) SetManifest(ctx context.Context, manifest domain.PermissionManifest) error {
	key := c.manifestKey(ctxutil.GetTenantID(ctx).Int64())
	return c.setIndexedJSON(ctx, key, c.manifestKeysSet(), manifest, jitterTTL(c.ttl))
}

func (c *permissionCache) ClearAllPermissionCaches(ctx context.Context) error {
	pipe := c.client.Pipeline()
	pipe.Eval(ctx, luaInvalidateParents, []string{c.parentKeysSet()})
	pipe.Eval(ctx, luaInvalidateParents, []string{c.actionKeysSet()})
	pipe.Eval(ctx, luaInvalidateParents, []string{c.manifestKeysSet()})
	_, err := pipe.Exec(ctx)
	return err
}
