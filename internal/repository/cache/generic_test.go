package cache

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testEntity struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

func TestEntityCache_Key(t *testing.T) {
	cache := NewEntityCache[testEntity](
		nil,
		"test:detail",
		10*time.Minute,
		func(e testEntity) string { return e.Code },
	)

	key := cache.Key(100, "sample_code")
	assert.Equal(t, "eiam:test:detail:100:sample_code", key)
}

func TestEntityCache_JitterTTL(t *testing.T) {
	baseTTL := 30 * time.Minute
	cache := NewEntityCache[testEntity](
		nil,
		"test:detail",
		baseTTL,
		func(e testEntity) string { return e.Code },
	)

	// 验证抖动范围严格在 ±10% 以内 (即 27m ~ 33m)
	minTTL := 27 * time.Minute
	maxTTL := 33 * time.Minute

	for range 100 {
		jittered := cache.JitterTTL()
		assert.GreaterOrEqual(t, jittered, minTTL)
		assert.LessOrEqual(t, jittered, maxTTL)
	}
}

func TestEntityCache_EmptyInputs(t *testing.T) {
	cache := NewEntityCache[testEntity](
		nil,
		"test:detail",
		10*time.Minute,
		func(e testEntity) string { return e.Code },
	)

	ctx := context.Background()

	// 1. Get 空代码直接返回 false，不调用底层 redis
	item, hit, err := cache.Get(ctx, 100, "")
	assert.NoError(t, err)
	assert.False(t, hit)
	assert.Empty(t, item.Code)

	// 2. Set 空代码直接安全返回
	err = cache.Set(ctx, 100, "", testEntity{})
	assert.NoError(t, err)

	// 3. Delete 空代码直接返回
	err = cache.Delete(ctx, 100, "")
	assert.NoError(t, err)

	// 4. DeleteMulti 空代码列表直接返回
	err = cache.DeleteMulti(ctx, 100, []string{"", ""})
	assert.NoError(t, err)

	// 5. GetMulti 空代码列表直接返回空映射
	hits, misses, err := cache.GetMulti(ctx, 100, []string{})
	assert.NoError(t, err)
	assert.Empty(t, hits)
	assert.Nil(t, misses)

	// 6. SetMulti 空切片直接安全返回
	err = cache.SetMulti(ctx, 100, []testEntity{})
	assert.NoError(t, err)
}

func BenchmarkEntityCache_Key(b *testing.B) {
	cache := NewEntityCache[testEntity](
		nil,
		"role:detail",
		30*time.Minute,
		func(e testEntity) string { return e.Code },
	)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = cache.Key(1001, "admin_role_super")
	}
}

func BenchmarkEntityCache_JitterTTL_Parallel(b *testing.B) {
	cache := NewEntityCache[testEntity](
		nil,
		"role:detail",
		30*time.Minute,
		func(e testEntity) string { return e.Code },
	)

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = cache.JitterTTL()
		}
	})
}

func newTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return client
}

func TestJSONCache_Read(t *testing.T) {
	testCases := []struct {
		name    string
		raw     string
		want    []string
		wantErr error
	}{
		{name: "未命中返回缓存哨兵错误", wantErr: ErrCacheNotFound},
		{name: "空列表是有效命中", raw: "[]", want: []string{}},
		{name: "按原顺序读取权限码", raw: `["view","get"]`, want: []string{"view", "get"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			client := newTestRedis(t)
			cache := jsonCache{client: client}
			if tc.raw != "" {
				require.NoError(t, client.Set(ctx, "codes", tc.raw, time.Minute).Err())
			}
			got, err := cache.getJSON[[]string](ctx, "codes")
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestJSONCache_RejectPartialResult(t *testing.T) {
	ctx := t.Context()
	client := newTestRedis(t)
	cache := jsonCache{client: client}
	require.NoError(t, client.Set(ctx, "codes", `["view",42]`, time.Minute).Err())

	codes, err := cache.getJSON[[]string](ctx, "codes")
	var typeErr *json.UnmarshalTypeError
	require.ErrorAs(t, err, &typeErr)
	require.Nil(t, codes)
}

func TestResourceCache_InvalidateServiceAPIs(t *testing.T) {
	ctx := t.Context()
	cache := NewResourceCache(newTestRedis(t))
	require.NoError(t, cache.SetAPI(ctx, "iam", "GET", "/list", domain.API{ID: 1}))
	require.NoError(t, cache.SetEmptyAPI(ctx, "iam", "GET", "/missing"))
	require.NoError(t, cache.SetAPI(ctx, "other", "GET", "/list", domain.API{ID: 2}))
	empty, err := cache.GetAPI(ctx, "iam", "GET", "/missing")
	require.NoError(t, err)
	require.EqualValues(t, EmptyAPIID, empty.ID)

	require.NoError(t, cache.InvalidateServiceAPIs(ctx, "iam"))
	testCases := []struct {
		name, service, path string
		wantID              int64
		wantErr             error
	}{
		{name: "清除服务接口", service: "iam", path: "/list", wantErr: ErrCacheNotFound},
		{name: "清除空对象哨兵", service: "iam", path: "/missing", wantErr: ErrCacheNotFound},
		{name: "保留其他服务同路径接口", service: "other", path: "/list", wantID: 2},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			api, err := cache.GetAPI(ctx, tc.service, "get", tc.path)
			require.ErrorIs(t, err, tc.wantErr)
			require.EqualValues(t, tc.wantID, api.ID)
		})
	}
}
