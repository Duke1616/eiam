package domain

import (
	"strconv"
	"strings"
)

// Tenant 租户空间主体
type Tenant struct {
	ID     int64
	Name   string
	Code   string // 租户编码：唯一标识，如 "acme"
	Domain string // 绑定域名
	Status int    // 1-活跃, 2-禁用
	Ctime  int64
	Utime  int64
}

// Membership 租户成员关联：这只是你和租户之间的"入驻契约"。
// 一切关于"你能干啥"的授权，全部移交给 Casbin 或 RoleService 处理。
type Membership struct {
	ID       int64
	TenantID int64
	UserID   int64
	Ctime    int64
}

// PersonalTenantCode 绑定不可复用的用户 ID，允许同名新账号创建自己的空间。
func PersonalTenantCode(userID int64) string {
	return "personal:" + strconv.FormatInt(userID, 10)
}

// IsPersonalTenantCode 保留新个人空间的编码命名空间。
func IsPersonalTenantCode(code string) bool {
	return strings.HasPrefix(code, "personal:")
}

// PersonalTenantOwner 从当前格式的空间编码读取所有者 ID。
func PersonalTenantOwner(code string) (int64, bool) {
	raw, ok := strings.CutPrefix(code, "personal:")
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil && id > 0
}
