package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/redis/go-redis/v9"
	"github.com/samber/lo"
)

// IPolicyCache 托管策略与主体绑定关系的仓储层专属缓存接口
//
//go:generate mockgen -package=cachemocks -destination=./mocks/policy.mock.go github.com/Duke1616/eiam/internal/repository/cache IPolicyCache
type IPolicyCache interface {
	Snapshot(ctx context.Context) (IPolicyCache, error)
	// GetPolicyByCode 获取指定租户下的单条策略实体详情；hit 为 true 表示命中缓存
	GetPolicyByCode(ctx context.Context, tid int64, code string) (domain.Policy, bool, error)
	// SetPolicyByCode 缓存指定租户下的单条策略实体详情
	SetPolicyByCode(ctx context.Context, tid int64, code string, p domain.Policy) error
	// DeletePolicyByCode 驱逐单条策略实体详情缓存
	DeletePolicyByCode(ctx context.Context, tid int64, code string) error
	// DeletePoliciesByCodes 批量驱逐策略实体详情缓存
	DeletePoliciesByCodes(ctx context.Context, tid int64, codes []string) error

	// GetPoliciesByCodes 批量获取策略详情；返回命中字典与未命中代码切片
	GetPoliciesByCodes(ctx context.Context, tid int64, codes []string) (map[string]domain.Policy, []string, error)
	// SetPolicies 批量回写策略详情缓存 (基于 Pipeline)
	SetPolicies(ctx context.Context, tid int64, policies []domain.Policy) error

	// GetAttachedCodes 获取主体挂载的策略代码列表；hit 为 true 表示命中 (支持空切片防穿透)
	GetAttachedCodes(ctx context.Context, tid int64, subType, subCode string) ([]string, bool, error)
	// BatchGetAttachedCodes 批量获取多个主体挂载的策略代码列表；返回命中字典(key 为 subject.URN())与未命中主体切片
	BatchGetAttachedCodes(ctx context.Context, tid int64, subjects []domain.Subject) (map[string][]string, []domain.Subject, error)
	// SetAttachedCodes 缓存主体挂载的策略代码列表
	SetAttachedCodes(ctx context.Context, tid int64, subType, subCode string, codes []string) error
	// DeleteAttached 驱逐特定主体的策略挂载列表缓存
	DeleteAttached(ctx context.Context, tid int64, subType, subCode string) error
	// DeleteAttachedBySubjects 批量驱逐多个主体的策略挂载列表缓存
	DeleteAttachedBySubjects(ctx context.Context, tid int64, subjects []domain.Subject) error
	// DeleteAttachedForAllTenants 跨租户驱逐指定主体的策略挂载列表缓存 (账号删除等跨租户清理场景)
	DeleteAttachedForAllTenants(ctx context.Context, subType, subCode string) error
}

type policyCache struct {
	generation string
	client     redis.Cmdable
	entity     *EntityCache[domain.Policy]
}

const attachedCodesPrefix = "eiam:policy:attached_codes:"

// NewPolicyCache 创建策略仓储缓存实例
func NewPolicyCache(client redis.Cmdable) IPolicyCache {
	return &policyCache{
		client: client,
		entity: NewEntityCache[domain.Policy](
			client,
			"policy:detail",
			30*time.Minute,
			func(p domain.Policy) string { return p.Code },
		),
	}
}

func (c *policyCache) attachedCodesKey(tid int64, subType, subCode string) string {
	return fmt.Sprintf("%s%d:%s:%s", attachedCodesPrefix, tid, subType, subCode)
}

// 注销会跨租户清理主体挂载，因此所有策略回填共享一个版本；更新只删除受影响的键。
const POLICY_GENERATION_KEY = "eiam:policy:generation"

func (c *policyCache) Snapshot(ctx context.Context) (IPolicyCache, error) {
	generation, err := c.client.Get(ctx, POLICY_GENERATION_KEY).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("获取策略缓存版本: %w", err)
	}
	snapshot := *c
	snapshot.generation = generation
	return &snapshot, nil
}
func (c *policyCache) GetPolicyByCode(ctx context.Context, tid int64, code string) (domain.Policy, bool, error) {
	p, hit, err := c.entity.Get(ctx, tid, code)
	if err != nil || !hit || p.TenantID != tid {
		return domain.Policy{}, false, err
	}
	return p, true, nil
}
func (c *policyCache) SetPolicyByCode(ctx context.Context, tid int64, code string, p domain.Policy) error {
	if code != p.Code {
		return fmt.Errorf("策略缓存编码不一致")
	}
	return c.SetPolicies(ctx, tid, []domain.Policy{p})
}
func (c *policyCache) DeletePolicyByCode(ctx context.Context, tid int64, code string) error {
	return c.DeletePoliciesByCodes(ctx, tid, []string{code})
}
func (c *policyCache) DeletePoliciesByCodes(ctx context.Context, tid int64, codes []string) error {
	keys := lo.Map(codes, func(code string, _ int) string { return c.entity.Key(tid, code) })
	return invalidateKeys(ctx, c.client, POLICY_GENERATION_KEY, keys)
}
func (c *policyCache) GetPoliciesByCodes(ctx context.Context, tid int64, codes []string) (map[string]domain.Policy, []string, error) {
	hits, misses, err := c.entity.GetMulti(ctx, tid, codes)
	for code, p := range hits {
		if p.TenantID != tid {
			delete(hits, code)
			misses = append(misses, code)
		}
	}
	return hits, misses, err
}
func (c *policyCache) SetPolicies(ctx context.Context, tid int64, policies []domain.Policy) error {
	return c.entity.fillVersioned(ctx, tid, POLICY_GENERATION_KEY, c.generation, lo.Filter(policies, func(p domain.Policy, _ int) bool { return p.TenantID == tid }))
}

func (c *policyCache) GetAttachedCodes(ctx context.Context, tid int64, subType, subCode string) ([]string, bool, error) {
	sub := domain.Subject{Type: subType, ID: subCode}
	hitMap, _, err := c.BatchGetAttachedCodes(ctx, tid, []domain.Subject{sub})
	if err != nil {
		return nil, false, err
	}
	codes, hit := hitMap[sub.URN()]
	return codes, hit, nil
}

func (c *policyCache) BatchGetAttachedCodes(ctx context.Context, tid int64, subjects []domain.Subject) (map[string][]string, []domain.Subject, error) {
	hitMap := make(map[string][]string, len(subjects))
	if len(subjects) == 0 {
		return hitMap, nil, nil
	}

	keys := make([]string, len(subjects))
	for i, sub := range subjects {
		keys[i] = c.attachedCodesKey(tid, sub.Type, sub.ID)
	}

	vals, err := c.client.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, subjects, err
	}

	var missing []domain.Subject
	for i, sub := range subjects {
		if i >= len(vals) || vals[i] == nil {
			missing = append(missing, sub)
			continue
		}
		raw, ok := vals[i].(string)
		if !ok {
			missing = append(missing, sub)
			continue
		}
		var codes []string
		if err = json.Unmarshal([]byte(raw), &codes); err != nil {
			missing = append(missing, sub)
			continue
		}
		hitMap[sub.URN()] = codes
	}
	return hitMap, missing, nil
}

func (c *policyCache) SetAttachedCodes(ctx context.Context, tid int64, subType, subCode string, codes []string) error {
	if codes == nil {
		codes = []string{}
	}

	data, err := json.Marshal(codes)
	if err != nil {
		return fmt.Errorf("序列化主体挂载代码缓存失败: %w", err)
	}

	key := c.attachedCodesKey(tid, subType, subCode)
	return c.client.Eval(ctx, VERSIONED_FILL_SCRIPT, []string{POLICY_GENERATION_KEY, key}, c.generation, c.entity.JitterTTL().Milliseconds(), data).Err()
}

func (c *policyCache) DeleteAttached(ctx context.Context, tid int64, subType, subCode string) error {
	key := c.attachedCodesKey(tid, subType, subCode)
	return invalidateKeys(ctx, c.client, POLICY_GENERATION_KEY, []string{key})
}

func (c *policyCache) DeleteAttachedBySubjects(ctx context.Context, tid int64, subjects []domain.Subject) error {
	keys := lo.Uniq(lo.FilterMap(subjects, func(sub domain.Subject, _ int) (string, bool) {
		if sub.Type == "" || sub.ID == "" {
			return "", false
		}
		return c.attachedCodesKey(tid, sub.Type, sub.ID), true
	}))
	return invalidateKeys(ctx, c.client, POLICY_GENERATION_KEY, keys)
}

// DeleteAttachedForAllTenants 按主体后缀匹配驱逐，主体编码可能含通配字符，不能交给 Redis 模式匹配
func (c *policyCache) DeleteAttachedForAllTenants(ctx context.Context, subType, subCode string) error {
	suffix := fmt.Sprintf(":%s:%s", subType, subCode)

	var (
		cursor uint64
		keys   []string
	)
	for {
		batch, next, err := c.client.Scan(ctx, cursor, attachedCodesPrefix+"*", 500).Result()
		if err != nil {
			return fmt.Errorf("扫描主体挂载缓存失败: %w", err)
		}
		for _, key := range batch {
			if strings.HasSuffix(key, suffix) {
				keys = append(keys, key)
			}
		}
		if next == 0 {
			break
		}
		cursor = next
	}

	return invalidateKeys(ctx, c.client, POLICY_GENERATION_KEY, keys)
}
