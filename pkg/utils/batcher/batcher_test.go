package batcher

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBatcher_FlushTriggers(t *testing.T) {
	testCases := []struct {
		name        string
		input       []int
		advance     time.Duration
		wantBatches [][]int
	}{
		{
			name:        "达到批量阈值立即提交完整批次",
			input:       []int{1, 2, 3, 4, 5, 6},
			wantBatches: [][]int{{1, 2, 3}, {4, 5, 6}},
		},
		{
			name:        "未达到间隔时保留尾批",
			input:       []int{1, 2, 3, 4},
			advance:     time.Second - time.Nanosecond,
			wantBatches: [][]int{{1, 2, 3}},
		},
		{
			name:        "到达间隔时只提交剩余记录",
			input:       []int{1, 2, 3, 4, 5},
			advance:     time.Second,
			wantBatches: [][]int{{1, 2, 3}, {4, 5}},
		},
		{
			name:        "多个空闲周期不产生空批次",
			input:       []int{1, 2},
			advance:     3 * time.Second,
			wantBatches: [][]int{{1, 2}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var batches [][]int
				flush := func(_ context.Context, batch []int) error {
					batches = append(batches, slices.Clone(batch))
					return nil
				}
				b := NewBatcher(flush, WithBatchSize[int](3), WithFlushInterval[int](time.Second))
				defer b.Close()

				for _, item := range tc.input {
					assert.True(t, b.Push(item))
				}
				synctest.Wait()
				time.Sleep(tc.advance)
				synctest.Wait()

				assert.Equal(t, tc.wantBatches, batches)
			})
		})
	}
}

func TestBatcher_DropProtection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		flush := func(context.Context, []int) error {
			<-release
			return nil
		}
		b := NewBatcher(flush, WithBatchSize[int](1), WithBufferCap[int](2))

		assert.True(t, b.Push(1))
		synctest.Wait()
		assert.True(t, b.Push(2))
		assert.True(t, b.Push(3))
		assert.False(t, b.Push(4))

		close(release)
		b.Close()
		assert.Equal(t, uint64(1), b.DroppedCount())
	})
}

func TestBatcher_CloseReportsFinalLoss(t *testing.T) {
	testCases := []struct {
		name        string
		flushErr    error
		wantDropped uint64
	}{
		{name: "全部写入成功"},
		{name: "尾批只有一条失败", flushErr: &PartialFailure{Failed: 1}, wantDropped: 1},
		{name: "整批失败", flushErr: errors.New("写入失败"), wantDropped: 2},
		{name: "失败数越界按整批统计", flushErr: &PartialFailure{Failed: 3}, wantDropped: 2},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var total, delta uint64
			flush := func(context.Context, []int) error { return tc.flushErr }
			report := func(n, d uint64) { total, delta = n, d }
			b := NewBatcher(flush, WithLossReporter[int](report), WithFlushInterval[int](time.Hour))

			assert.True(t, b.Push(1))
			assert.True(t, b.Push(2))
			b.Close()

			assert.Equal(t, tc.wantDropped, b.DroppedCount())
			assert.Equal(t, tc.wantDropped, total)
			assert.Equal(t, tc.wantDropped, delta)
		})
	}
}

func TestBatcher_ConcurrentCloseAndPush(t *testing.T) {
	const workers = 8
	const itemsPerWorker = 1000
	var delivered uint64
	b := NewBatcher(func(_ context.Context, batch []int) error {
		delivered += uint64(len(batch))
		return nil
	})

	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range itemsPerWorker {
				b.Push(1)
			}
		}()
	}
	close(start)
	b.Close()
	wg.Wait()

	assert.Equal(t, uint64(workers*itemsPerWorker), delivered+b.DroppedCount())
}
