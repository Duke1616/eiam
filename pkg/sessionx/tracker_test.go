package sessionx

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestExtendDoesNotRestoreRevokedSession(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	tracker := NewRedisTracker(client, time.Hour)
	ctx := context.Background()
	require.NoError(t, tracker.Track(ctx, 7, "active"))
	require.NoError(t, tracker.Track(ctx, 7, "revoked"))
	require.NoError(t, tracker.Revoke(ctx, 7, "revoked"))
	server.FastForward(50 * time.Minute)

	extended, err := tracker.Extend(ctx, 7, "revoked")
	require.NoError(t, err)
	require.False(t, extended)
	extended, err = tracker.Extend(ctx, 7, "active")
	require.NoError(t, err)
	require.True(t, extended)

	server.FastForward(20 * time.Minute)
	alive, err := tracker.Alive(ctx, 7, "active")
	require.NoError(t, err)
	require.True(t, alive)
	alive, err = tracker.Alive(ctx, 7, "revoked")
	require.NoError(t, err)
	require.False(t, alive)
}
