# 路由能力绑定与 SDK 迁移

新接入使用 `RouteRegistry`。每台 Gin engine 有一份独立的注册表，按 HTTP 方法和完整路由模板存放元数据。多个路由可复用同一个 handler，也可以为同一个路径的不同 HTTP 方法声明独立权限。

```go
routes := capability.NewRouteRegistry(engine)

// 先挂载应用的登录中间件，再创建仅登录组和受控组。
identity := routes.Group("/api/account")
identity.GET("/profile", ginx.W(handler.Profile))

private := routes.ProtectedGroup("/api/manager", client.CheckPolicyWithRoutes(routes))
private.GET("/detail/:id", ginx.W(handler.Detail), registry.Define("任务详情", "get").Route())
private.POST("/update", ginx.B[UpdateTaskReq](handler.Update),
    registry.Define("更新任务", "edit").Needs("get").Route())

routes.Seal()
// 在同步器现有选项中，用以下选项替换 WithRouter(engine)。
syncer.WithOption(capability.WithRouteRegistry(routes))
```

`Group` 注册时可省略能力绑定，也可给仅登录路由添加免审或资产元数据。全部为普通路由的组也可以使用原生 Gin。公共、仅登录和受控路由的中间件由装配层决定。

`ProtectedGroup` 及其子组要求每条路由都提供一个有效绑定。漏写时注册立即失败，错误包含 HTTP 方法和完整路由模板。需要给单条路由加中间件时，可以通过 `g.Group("", middleware).GET(path, handler, binding)` 继承原组配置并附加中间件。`Seal()` 应在开始接收请求或同步资产前调用。运行期的 `CheckPolicyWithRoutes` 仍会拒绝缺少绑定的已匹配路由。

`Define`、`Needs`、`NoSync`、`NoAudit` 和 `AccessScope` 声明沿用原有语义。EIAM 本地审计读取路由的 `NoAudit`，下游 SDK 仍按鉴权中心返回的审计决定上报。原 `BindNamed` 的自定义名称可写为 `cap.Route(capability.WithName(name))`，历史构建器的能力声明也可通过 `Capability(...).Route()` 传给路由组。

## 旧版兼容范围

- `Bind`、`BindNamed`、`Handle`、`CheckPolicy()`、`WithRouter(...)` 和 `GetResourceInfo(uintptr)` 保留，既有调用可以继续编译。旧绑定依赖函数代码指针，同一进程中的指针碰撞仍会覆盖元数据。
- EIAM 内置路由已切换到新绑定。etask、eflow 等独立项目可以按各自的节奏迁移。只升级 EIAM 服务端或下游依赖版本，仍使用旧绑定的进程不会自动修复。
- 同一服务切换时，应一起迁移受控路由、鉴权和资产同步。新注册表与旧指针表分开读取，不能只换其中一步，也不能只迁一部分受控路由后就上报新表。
- 资产上报协议、路由地址和权限码保持原样。上线前按 `method + path` 对照权限码、免审和数据范围配置，上线后确认 EIAM 已应用正确的资产快照。滚动升级时避免仍带有错误映射的旧实例再为同一服务上报快照。
