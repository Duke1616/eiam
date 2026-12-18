# EIAM 全局权限大盘与元数据字典

> 本文档由 `permgen` 基于全仓 AST 静态分析自动生成。请勿手动修改。
>
> 💡 **联动包含机制**：当为角色分配某项操作权限时，系统将**自动附带拥有**其“联动包含”中的权限，无需管理员手动重复勾选（例如：勾选“修改用户”会自动附带拥有“用户详情”权限）。

- **受控业务模块数**: 12
- **受控权限点总数**: 110


## 模块: 安全审计 (`audit`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/audit/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 查看认证审计 | `iam:audit:view_auth` | 租户级 | 本级 | 正常 | - | `internal/web/audit/handler.go` 行 38 |
| 查看操作审计 | `iam:audit:view_operation` | 租户级 | 本级 | 正常 | - | `internal/web/audit/handler.go` 行 39 |

---


## 模块: 部门管理 (`department`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/department/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建部门 | `iam:department:add` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 29 |
| 分配部门成员 | `iam:department:assign` | 租户级 | 本级 | 正常 | 用户列表 · `iam:user:view` | `internal/web/department/handler.go` 行 35 |
| 删除部门 | `iam:department:delete` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 32 |
| 修改部门 | `iam:department:edit` | 租户级 | 本级 | 正常 | 部门详情 · `iam:department:get` | `internal/web/department/handler.go` 行 30 |
| 部门详情 | `iam:department:get` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 34 |
| 部门成员列表 | `iam:department:members` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 38 |
| 移除部门成员 | `iam:department:remove` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 37 |
| 部门树 | `iam:department:view` | 租户级 | 本级 | 正常 | - | `internal/web/department/handler.go` 行 33 |

---


## 模块: 用户分组 (`group`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/group/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建用户组 | `iam:group:add` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 31 |
| 分配组成员 | `iam:group:assign_members` | 租户级 | 本级 | 正常 | 用户列表 · `iam:user:view`<br>用户组列表 · `iam:group:view` | `internal/web/group/handler.go` 行 37 |
| 用户组分配角色 | `iam:group:assign_role` | 租户级 | 本级 | 正常 | 角色列表 · `iam:role:view`<br>用户组列表 · `iam:group:view` | `internal/web/group/handler.go` 行 45 |
| 删除用户组 | `iam:group:delete` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 34 |
| 修改用户组 | `iam:group:edit` | 租户级 | 本级 | 正常 | 用户组详情 · `iam:group:get` | `internal/web/group/handler.go` 行 32 |
| 用户组详情 | `iam:group:get` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 36 |
| 组成员列表 | `iam:group:members` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 40 |
| 移除组成员 | `iam:group:remove_members` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 39 |
| 用户组解绑角色 | `iam:group:remove_role` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 47 |
| 查看用户组角色 | `iam:group:roles` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 48 |
| 用户组列表 | `iam:group:view` | 租户级 | 本级 | 正常 | - | `internal/web/group/handler.go` 行 35 |

---


## 模块: 身份源管理 (`identity_source`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/identity_source/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 删除身份源 | `iam:identity_source:delete` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 34 |
| 身份源详情 | `iam:identity_source:detail` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 35 |
| 保存身份源 | `iam:identity_source:save` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 32 |
| 测试身份源连接 | `iam:identity_source:test` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 36 |
| 切换启用状态 | `iam:identity_source:toggle` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 37 |
| 身份源列表 | `iam:identity_source:view` | 系统级 | 本级 | 正常 | - | `internal/web/identity_source/handler.go` 行 33 |

---


## 模块: 统一身份提供商 (`idp`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/idp/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建接入应用 | `iam:idp:create` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 71 |
| 删除接入应用 | `iam:idp:delete` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 75 |
| 接入应用详情 | `iam:idp:detail` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 76 |
| 接入应用列表 | `iam:idp:list` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 74 |
| 重置应用密钥 | `iam:idp:reset_secret` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 73 |
| 获取SAML接入描述符 | `iam:idp:saml_descriptor` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 79 |
| 轮换SAML证书 | `iam:idp:saml_rotate_cert` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 80 |
| 更新接入应用 | `iam:idp:update` | 租户级 | 本级 | 正常 | - | `internal/web/idp/handler.go` 行 72 |

---


## 模块: 成员治理 (`invitation`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/invitation/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建邀请 | `iam:invitation:add` | 租户级 | 本级 | 正常 | 角色列表 · `iam:role:view` | `internal/web/invitation/handler.go` 行 45 |
| 批量撤回邀请 | `iam:invitation:batch_delete` | 租户级 | 本级 | 正常 | - | `internal/web/invitation/handler.go` 行 50 |
| 撤回邀请 | `iam:invitation:delete` | 租户级 | 本级 | 正常 | - | `internal/web/invitation/handler.go` 行 49 |
| 处理申请 | `iam:invitation:handle_request` | 租户级 | 本级 | 正常 | - | `internal/web/invitation/handler.go` 行 55 |
| 邀请列表 | `iam:invitation:view` | 租户级 | 本级 | 正常 | - | `internal/web/invitation/handler.go` 行 47 |
| 申请列表 | `iam:invitation:view_requests` | 租户级 | 本级 | 正常 | - | `internal/web/invitation/handler.go` 行 53 |

---


## 模块: 权限管理 (`permission`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/permission/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 权限资产清单 | `iam:permission:manifest` | 租户级 | 本级 | 正常 | 批量根据 URN 查询菜单详情 · `iam:permission:menus_by_urns` | `internal/web/permission/handler.go` 行 79 |
| 批量根据 URN 查询菜单详情 | `iam:permission:menus_by_urns` | 租户级 | 本级 | 静默 (不暴露) | - | `internal/web/permission/handler.go` 行 83 |
| 搜索授权主体 | `iam:permission:search_subjects` | 租户级 | 本级 | 正常 | - | `internal/web/permission/handler.go` 行 82 |
| 授权治理列表 | `iam:permission:view_authorizations` | 租户级 | 本级 | 正常 | - | `internal/web/permission/handler.go` 行 81 |

---


## 模块: 策略管理 (`policy`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/policy/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建策略 | `iam:policy:add` | 租户级 | 本级 | 正常 | 权限资产清单 · `iam:permission:manifest` | `internal/web/policy/handler.go` 行 40 |
| 批量绑定策略 | `iam:policy:batch_attach` | 租户级 | 本级 | 正常 | 策略列表 · `iam:policy:view`<br>搜索授权主体 · `iam:permission:search_subjects` | `internal/web/policy/handler.go` 行 51 |
| 批量删除策略 | `iam:policy:batch_delete` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 57 |
| 批量解绑策略 | `iam:policy:batch_detach` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 53 |
| 删除策略 | `iam:policy:delete` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 56 |
| 解绑策略 | `iam:policy:detach` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 50 |
| 修改策略 | `iam:policy:edit` | 租户级 | 本级 | 正常 | 权限资产清单 · `iam:permission:manifest`<br>策略详情 · `iam:policy:get` | `internal/web/policy/handler.go` 行 42 |
| 策略详情 | `iam:policy:get` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 47 |
| 策略列表 | `iam:policy:view` | 租户级 | 本级 | 正常 | - | `internal/web/policy/handler.go` 行 46 |

---


## 模块: 角色管理 (`role`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/group/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建角色 | `iam:role:add` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 42 |
| 添加父角色 | `iam:role:add_parent` | 租户级 | 本级 | 正常 | 角色列表 · `iam:role:view` | `internal/web/role/handler.go` 行 56 |
| 分析内联策略 | `iam:role:analysis` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 55 |
| 批量分配角色 | `iam:role:batch_assign` | 租户级 | 本级 | 正常 | 角色列表 · `iam:role:view`<br>用户列表 · `iam:user:view` | `internal/web/role/handler.go` 行 51 |
| 批量删除角色 | `iam:role:batch_delete` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 48 |
| 批量移除角色 | `iam:role:batch_unassign` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 53 |
| 删除角色 | `iam:role:delete` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 47 |
| 修改角色 | `iam:role:edit` | 租户级 | 本级 | 正常 | 角色详情 · `iam:role:get` | `internal/web/role/handler.go` 行 43 |
| 角色详情 | `iam:role:get` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 46 |
| 移除父角色 | `iam:role:remove_parent` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 58 |
| 移除角色分配 | `iam:role:unassign` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 54 |
| 角色列表 | `iam:role:view` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 45 |
| 查看个人角色 | `iam:role:view_mine` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 62 |
| 获取父角色 | `iam:role:view_parents` | 租户级 | 本级 | 正常 | - | `internal/web/role/handler.go` 行 59 |
| 查询角色关联分组 | `iam:role:view_role_groups` | 租户级 | 跨域 (group) | 正常 | - | `internal/web/group/handler.go` 行 43 |
| 角色关联用户列表 | `iam:role:view_role_members` | 租户级 | 跨域 (user) | 正常 | - | `internal/web/user/handler.go` 行 132 |
| 查询角色策略 | `iam:role:view_role_policies` | 租户级 | 跨域 (policy) | 正常 | - | `internal/web/policy/handler.go` 行 62 |

---


## 模块: 服务接入管理 (`service`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/discovery/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 注册外部服务 | `iam:service:add` | 租户级 | 本级 | 正常 | - | `internal/web/discovery/handler.go` 行 81 |
| 删除外部服务 | `iam:service:delete` | 租户级 | 本级 | 正常 | - | `internal/web/discovery/handler.go` 行 83 |
| 更新外部服务 | `iam:service:edit` | 租户级 | 本级 | 正常 | - | `internal/web/discovery/handler.go` 行 82 |
| 签发服务令牌 | `iam:service:generate_token` | 租户级 | 本级 | 正常 | - | `internal/web/discovery/handler.go` 行 84 |
| 服务目录列表 | `iam:service:view` | 租户级 | 本级 | 正常 | - | `internal/web/discovery/handler.go` 行 80 |

---


## 模块: 租户管理 (`tenant`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/tenant/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建租户空间 | `iam:tenant:add` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 58 |
| 分配租户成员 | `iam:tenant:assign` | 系统级 | 本级 | 正常 | 用户列表 · `iam:user:view` | `internal/web/tenant/handler.go` 行 70 |
| 批量分配租户成员 | `iam:tenant:batch_assign` | 系统级 | 本级 | 正常 | 用户列表 · `iam:user:view` | `internal/web/tenant/handler.go` 行 74 |
| 批量删除租户 | `iam:tenant:batch_delete` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 64 |
| 批量移除租户成员 | `iam:tenant:batch_unassign` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 76 |
| 删除租户空间 | `iam:tenant:delete` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 63 |
| 修改租户信息 | `iam:tenant:edit` | 系统级 | 本级 | 正常 | 查看租户详情 · `iam:tenant:get` | `internal/web/tenant/handler.go` 行 61 |
| 查看租户详情 | `iam:tenant:get` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 65 |
| 切换租户空间 | `iam:tenant:switch` | 租户级 | 本级 | 静默 (不暴露) | - | `internal/web/tenant/handler.go` 行 48 |
| 移除租户成员 | `iam:tenant:unassign` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 72 |
| 全量租户列表 | `iam:tenant:view` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 59 |
| 批量查询租户 | `iam:tenant:view_by_ids` | 系统级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 60 |
| 查看租户成员 | `iam:tenant:view_members` | 租户级 | 本级 | 正常 | - | `internal/web/tenant/handler.go` 行 68 |
| 查询我的租户列表 | `iam:tenant:view_mine` | 租户级 | 本级 | 静默 (不暴露) | - | `internal/web/tenant/handler.go` 行 43 |

---


## 模块: 用户管理 (`user`)

- **所属服务**: `iam`
- **定义源码**: `internal/web/group/handler.go`

| 操作名称 | 完整权限码 | 作用域 | 归属类型 | 暴露状态 | 联动包含权限 | 宿主源码位置 |
|:---|:---|:---|:---|:---|:---|:---|
| 创建用户 | `iam:user:add` | 租户级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 104 |
| 批量删除用户 | `iam:user:batch_delete` | 系统级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 109 |
| 删除用户 | `iam:user:delete` | 系统级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 107 |
| 停用用户 | `iam:user:disable` | 系统级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 111 |
| 修改用户 | `iam:user:edit` | 租户级 | 本级 | 正常 | 用户详情 · `iam:user:get` | `internal/web/user/handler.go` 行 105 |
| 启用用户 | `iam:user:enable` | 系统级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 113 |
| 用户详情 | `iam:user:get` | 租户级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 119 |
| 刷新 LDAP 缓存 | `iam:ldap:refresh` | 租户级 | 子级 (ldap) | 正常 | - | `internal/web/user/handler.go` 行 125 |
| 搜索 LDAP | `iam:ldap:search` | 租户级 | 子级 (ldap) | 正常 | - | `internal/web/user/handler.go` 行 123 |
| 同步 LDAP | `iam:ldap:sync` | 租户级 | 子级 (ldap) | 正常 | - | `internal/web/user/handler.go` 行 124 |
| 停用联动预览 | `iam:user:linkage` | 系统级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 115 |
| 退出登录 | `iam:user:logout` | 租户级 | 本级 | 静默 (不暴露) | - | `internal/web/user/handler.go` 行 87 |
| 治理外部身份 | `iam:user:manage_identity` | 租户级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 128 |
| 个人信息 | `iam:user:profile` | 租户级 | 本级 | 静默 (不暴露) | - | `internal/web/user/handler.go` 行 84 |
| 解绑外部身份 | `iam:user:unbind_identity` | 租户级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 129 |
| 用户列表 | `iam:user:view` | 租户级 | 本级 | 正常 | - | `internal/web/user/handler.go` 行 118 |
| 查询用户所属分组 | `iam:user:view_user_groups` | 租户级 | 跨域 (group) | 正常 | - | `internal/web/group/handler.go` 行 41 |
| 查询用户策略 | `iam:user:view_user_policies` | 租户级 | 跨域 (policy) | 正常 | - | `internal/web/policy/handler.go` 行 60 |
| 查询用户角色 | `iam:user:view_user_roles` | 租户级 | 跨域 (role) | 正常 | - | `internal/web/role/handler.go` 行 65 |
| 查询用户所属租户 | `iam:user:view_user_tenants` | 租户级 | 跨域 (tenant) | 正常 | - | `internal/web/tenant/handler.go` 行 80 |

---


