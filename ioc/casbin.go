package ioc

import (
	"fmt"
	"log"
	"time"

	"github.com/Duke1616/eiam/internal/repository"
	"github.com/casbin/casbin/v2/persist"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	defaultrolemanager "github.com/casbin/casbin/v2/rbac/default-role-manager"
	gormAdapter "github.com/casbin/gorm-adapter/v3"
	redisWatcher "github.com/casbin/redis-watcher/v2"
	_ "github.com/go-sql-driver/mysql"
	"github.com/redis/go-redis/v9"
	"github.com/spf13/viper"
	"gorm.io/gorm"
)

const (
	rbacModel = `[request_definition]
r = sub, obj

[policy_definition]
p = sub, obj

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, "ANY") && r.obj == p.obj`
)

// InitCasbin 初始化 Casbin SyncedEnforcer
func InitCasbin(casbinDB *gorm.DB, w persist.Watcher) *casbin.SyncedEnforcer {
	adapter, err := gormAdapter.NewAdapterByDB(casbinDB)
	if err != nil {
		panic(fmt.Errorf("初始化 Casbin Adapter 失败: %w", err))
	}

	m, err := model.NewModelFromString(rbacModel)
	if err != nil {
		panic(fmt.Errorf("Casbin 模型解析失败: %w", err))
	}

	enforcer, err := casbin.NewSyncedEnforcer(m, adapter)
	if err != nil {
		panic(fmt.Errorf("Enforcer 初始化失败: %w", err))
	}

	if err = enforcer.SetWatcher(w); err != nil {
		panic(fmt.Errorf("注册权限监听器失败: %w", err))
	}
	if err = w.SetUpdateCallback(func(rev string) {
		// NOTE: 收到分布式集群其他实例的策略变更通知时，必须重新加载策略以保证多实例一致性
		if err := enforcer.LoadPolicy(); err != nil {
			log.Printf("重新加载角色关系失败: %v", err)
		}
	}); err != nil {
		panic(fmt.Errorf("注册角色同步回调失败: %w", err))
	}

	enforcer.EnableLog(false)
	if err = enforcer.LoadPolicy(); err != nil {
		panic(err)
	}

	enforcer.StartAutoLoadPolicy(time.Minute)

	// 核心配置 —— 全局域穿透逻辑
	// 当我们在某个租户 TID 下查找角色关系时，如果规则是定义在全局域 ctxutil.SystemTenantIDStr 下的，
	// 通过下述匹配函数，Casbin 会自动将 TID 匹配到 ctxutil.SystemTenantIDStr，从而实现全局继承关系的自动解析。
	enforcer.GetRoleManager().(*defaultrolemanager.RoleManager).AddDomainMatchingFunc("DomainMatch", func(d1, d2 string) bool {
		return d1 == d2 || d2 == ctxutil.SystemTenantIDStr
	})

	return enforcer
}

func InitRoleWatcher() persist.Watcher {
	type RedisConfig struct {
		Addr     string `mapstructure:"addr"`
		DB       int    `mapstructure:"db"`
		UserName string `mapstructure:"username"`
		Password string `mapstructure:"password"`
	}
	var cfg RedisConfig
	if err := viper.UnmarshalKey("casbin.redis", &cfg); err != nil {
		panic(fmt.Errorf("读取 Casbin Redis 配置失败: %w", err))
	}

	w, err := redisWatcher.NewWatcher(cfg.Addr, redisWatcher.WatcherOptions{
		Options: redis.Options{
			DB:       cfg.DB,
			Username: cfg.UserName,
			Password: cfg.Password,
		},
		Channel: "/casbin",
	})
	if err != nil {
		panic(err)
	}

	return w
}

// InitRoleNotifier 关系已提交，刷新失败不能向调用者谎报事务回滚；定时加载兜底。
func InitRoleNotifier(en *casbin.SyncedEnforcer, w persist.Watcher) repository.RoleChangeNotifier {
	return func() {
		if err := en.LoadPolicy(); err != nil {
			log.Printf("提交后刷新角色关系失败: %v", err)
		}
		if err := w.Update(); err != nil {
			log.Printf("通知其他节点刷新角色关系失败: %v", err)
		}
	}
}
