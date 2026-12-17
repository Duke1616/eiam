package migration

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"gorm.io/gorm"
)

// Config 通用迁移配置
type Config struct {
	MongoDSN               string
	MongoDBName            string
	MySQLSrcDSN            string
	MySQLDstDSN            string
	BatchSize              int
	Timeout                time.Duration
	AutoMigrate            bool
	Truncate               bool
	DryRun                 bool
	Force                  bool
	SkipResetAutoIncrement bool
}

// MigrationEnv 迁移环境变量，承载数据源连接
type MigrationEnv struct {
	MongoDB         *mongo.Database
	MySQLSrc        *gorm.DB // 可选，由 config 决定是否初始化
	MySQLDst        *gorm.DB
	BatchSize       int
	DryRun          bool
	DefaultTenantID *int64 // 默认租户 ID 指针，若设置则批量写入时自动覆盖
}

// Result 单次迁移结果记录
type Result struct {
	Read      int64
	Converted int64
	Written   int64
}

// Migrator 迁移执行者接口
type Migrator interface {
	// Name 返回用于注册及记录迁移历史的任务名称。
	Name() string
	// Destination 返回目标模型供目标表初始化使用。
	Destination() any
	// Migrate 按给定数据源与目标连接执行迁移并汇总结果。
	Migrate(ctx context.Context, env MigrationEnv) (Result, error)
}

// Hook 迁移生命周期钩子
type Hook func(ctx context.Context, env MigrationEnv) error

// Reader 泛型数据源读取接口
type Reader[S any] interface {
	// ReadNext 读取下一批来源记录供批处理管线使用。
	ReadNext(ctx context.Context, env MigrationEnv) ([]S, error)
	// Close 释放读取阶段占用的游标或连接资源。
	Close(ctx context.Context) error
}

// Transformer 泛型数据模型转换接口
type Transformer[S any, D any] interface {
	// Transform 把一条源记录转换为目标记录集合。
	Transform(src S) ([]D, error)
}

// Writer 泛型数据写入接口
type Writer[D any] interface {
	// Write 写入一批目标记录并返回实际写入条数。
	Write(ctx context.Context, env MigrationEnv, batch []D) (int64, error)
}

// MongoMigration 1:1 的 MongoDB 到 MySQL 迁移规约
type MongoMigration[S any, D any] interface {
	// Name 返回用于注册及记录迁移历史的任务名称。
	Name() string
	// CollectionName 返回源 MongoDB 集合名称。
	CollectionName() string
	// Convert 将源记录转换为一条目标记录。
	Convert(src S) D
}

// MongoMigrationMany 1:N 的 MongoDB 到 MySQL 迁移规约
type MongoMigrationMany[S any, D any] interface {
	// Name 返回用于注册及记录迁移历史的任务名称。
	Name() string
	// CollectionName 返回源 MongoDB 集合名称。
	CollectionName() string
	// ConvertMany 将源记录展开为多条目标记录。
	ConvertMany(src S) []D
}

// MySQLMigration 1:1 的 MySQL 到 MySQL 迁移规约 (支持 eflow)
type MySQLMigration[T any] interface {
	// Name 返回用于注册及记录迁移历史的任务名称。
	Name() string
	// Source 返回用于读取源 MySQL 表的模型。
	Source() any
	// Destination 返回目标模型供目标表初始化使用。
	Destination() any
}

// IAutoIncrementSyncer 代表支持在迁移结束后同步自增主键起点的迁移器
type IAutoIncrementSyncer interface {
	// SyncAutoIncrement 在迁移后调整起点，避免新记录与已迁移主键冲突。
	SyncAutoIncrement(ctx context.Context, env MigrationEnv) error
}
