package ioc

import (
	"context"

	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/pkg/web/capability"
	grpcpkg "github.com/Duke1616/etask/pkg/grpc"
)

// App 核心应用容器
type App struct {
	// Web 容器组件
	Web *WebServer
	// GRPC 服务组件
	Server *grpcpkg.Server
	// Init 资产初始化器
	Init resource.IInitializer
	// Providers 权限能力供应者清单
	Providers []capability.PermissionProvider
	// Tasks 调度任务清单
	Tasks []Task
}

// Task 调度平台上的长任务 —— 各种补偿任务、消费者等
type Task interface {
	// Start 启动应用并传递启动阶段的错误。
	Start(ctx context.Context)
}
