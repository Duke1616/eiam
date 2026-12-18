package dao

import (
	"context"
	"sync"

	"gorm.io/gorm"
)

// txKey 是 GORM 事务对象在 context.Context 中的统一键。
//
// NOTE: permRepo 和 resRepo 共享同一个 txKey，确保当外层（如 engine.Ingest）
// 开启一个跨 DAO 的事务时，两个 DAO 都能正确加入同一个数据库事务，
// 而不会各自独立开事务导致原子性被打破。
type txKey struct{}
type commitKey struct{}
type commitHooks struct {
	mu        sync.Mutex
	callbacks []func()
}

func (h *commitHooks) add(notify func()) {
	if notify == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.callbacks = append(h.callbacks, notify)
}

// AfterCommit 避免事务提交之前驱逐缓存导致其他会话回填旧数据。
func AfterCommit(ctx context.Context, notify func()) {
	if notify == nil {
		return
	}
	if hooks, ok := ctx.Value(commitKey{}).(*commitHooks); ok {
		hooks.add(notify)
		return
	}
	notify()
}

// transactionDB 让级联清理复用外层事务，并将当前租户上下文绑定到事务连接。
func transactionDB(ctx context.Context, db *gorm.DB) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return tx.WithContext(ctx)
	}
	return db.WithContext(ctx)
}

// doTx 统一事务入口（REQUIRED 语义）：若外层已开启事务则直接复用，避免产生多余 SAVEPOINT；
// 否则开启新事务，并将事务对象绑定到上下文中供内层 DAO 复用。
func doTx(ctx context.Context, db *gorm.DB, fn func(context.Context) error) error {
	if _, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return fn(ctx)
	}
	// 只有最外层事务提交成功才允许发布关系变更。
	hooks := &commitHooks{}
	err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(context.WithValue(ctx, txKey{}, tx), commitKey{}, hooks))
	})
	if err != nil {
		return err
	}
	for _, notify := range hooks.callbacks {
		notify()
	}
	return nil
}
