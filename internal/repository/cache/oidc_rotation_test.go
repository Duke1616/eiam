package cache

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRotateRefreshTokenAllowsOneConcurrentReplacement(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	cache := NewOidcCache(client)
	old := []byte("old-session")
	require.NoError(t, cache.SaveRefreshToken(ctx, "old", old))
	require.NoError(t, cache.TrackUserRefreshToken(ctx, "7", "old"))

	type outcome struct {
		token   string
		rotated bool
		err     error
	}
	const workers = 8
	results := make(chan outcome, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			token := fmt.Sprintf("next-%d", i)
			rotated, err := cache.RotateRefreshToken(ctx, "7", "old", token, old, []byte(token))
			results <- outcome{token: token, rotated: rotated, err: err}
		})
	}
	wg.Wait()
	close(results)

	var winners []string
	for item := range results {
		require.NoError(t, item.err)
		if item.rotated {
			winners = append(winners, item.token)
		}
	}
	require.Len(t, winners, 1)
	require.False(t, server.Exists(refreshTokenPrefix+"old"))
	members, err := client.SMembers(ctx, userRefreshTokensPrefix+"7").Result()
	require.NoError(t, err)
	require.Equal(t, winners, members)
	data, err := cache.GetRefreshToken(ctx, winners[0])
	require.NoError(t, err)
	require.Equal(t, winners[0], string(data))
}
