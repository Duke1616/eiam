package batcher

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// Option 批处理器配置选项
type Option[T any] func(*Batcher[T])

// WithBatchSize 配置单批次最大容量
func WithBatchSize[T any](size int) Option[T] {
	return func(b *Batcher[T]) {
		if size > 0 {
			b.batchSize = size
		}
	}
}

// WithBufferCap 配置内存通道最大队列容量
func WithBufferCap[T any](capacity int) Option[T] {
	return func(b *Batcher[T]) {
		if capacity > 0 {
			b.bufferCap = capacity
		}
	}
}

// WithFlushInterval 配置定时强刷间隔
func WithFlushInterval[T any](interval time.Duration) Option[T] {
	return func(b *Batcher[T]) {
		if interval > 0 {
			b.flushInterval = interval
		}
	}
}

// WithLossReporter 在批处理协程完成计数后通知调用方，避免在请求路径同步告警。
func WithLossReporter[T any](report func(total, delta uint64)) Option[T] {
	return func(b *Batcher[T]) { b.onLoss = report }
}

// PartialFailure 仅在下游明确返回部分失败数量时使用，避免重复统计已接收的数据。
type PartialFailure struct{ Failed int }

func (e *PartialFailure) Error() string { return "批次部分写入失败" }

// FlushFunc 批量消费回调函数
type FlushFunc[T any] func(ctx context.Context, batch []T) error

// Batcher 通用高性能非阻塞异步批聚合引擎
// 具备内存环形缓冲、定时定量双触发调度、Fail-Safe 丢弃保护与优雅停机能力
type Batcher[T any] struct {
	batchSize     int
	bufferCap     int
	flushInterval time.Duration
	flushFn       FlushFunc[T]

	queue       chan T
	dropCounter atomic.Uint64
	mu          sync.RWMutex
	closed      bool
	onLoss      func(total, delta uint64)
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

// NewBatcher 构建并启动异步批处理器
func NewBatcher[T any](flushFn FlushFunc[T], opts ...Option[T]) *Batcher[T] {
	b := &Batcher[T]{
		batchSize:     50,
		bufferCap:     2000,
		flushInterval: 500 * time.Millisecond,
		flushFn:       flushFn,
	}

	for _, opt := range opts {
		opt(b)
	}

	b.queue = make(chan T, b.bufferCap)
	b.wg.Add(1)
	go b.scheduler()

	return b
}

// Push 与关闭队列互斥，避免向已关闭通道发送导致竞态。
func (b *Batcher[T]) Push(item T) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		b.dropCounter.Add(1)
		return false
	}
	select {
	case b.queue <- item:
		return true
	default:
		b.dropCounter.Add(1)
		return false
	}
}

// DroppedCount 获取自启动以来被安全丢弃的元素总量 (用于健康检查与监控告警)
func (b *Batcher[T]) DroppedCount() uint64 {
	return b.dropCounter.Load()
}

// scheduler 调度核心：结合通道事件与定时器实现双触发批处理
func (b *Batcher[T]) scheduler() {
	defer b.wg.Done()

	ticker := time.NewTicker(b.flushInterval)
	defer ticker.Stop()

	batch := make([]T, 0, b.batchSize)

	var reported uint64
	flush := func() {
		defer func() {
			if total := b.DroppedCount(); b.onLoss != nil && total > reported {
				b.onLoss(total, total-reported)
				reported = total
			}
		}()

		if len(batch) == 0 {
			return
		}
		// 独立上下文避免受外部中断影响
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := b.flushFn(ctx, batch); err != nil {
			lost := len(batch)
			var partial *PartialFailure
			if errors.As(err, &partial) && partial.Failed > 0 && partial.Failed < lost {
				lost = partial.Failed
			}
			b.dropCounter.Add(uint64(lost))
		}
		cancel()
		batch = make([]T, 0, b.batchSize)
	}

	for {
		select {
		case item, ok := <-b.queue:
			if !ok {
				// 通道关闭，刷出尾部残余数据后退出
				flush()
				return
			}
			batch = append(batch, item)
			if len(batch) >= b.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// Close 优雅停止批处理器：关闭队列、等待积压数据全部刷出 (幂等安全，多次调用无副作用)
func (b *Batcher[T]) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		close(b.queue)
		b.mu.Unlock()
		b.wg.Wait()
	})
}
