package domain

import "strings"

// PersonalTokenPrefix 个人访问令牌（Personal Access Token）统一前缀
// 用于鉴权入口区分个人 API Token 与用户交互会话
const PersonalTokenPrefix = "eiam_pat_"

// IsPersonalToken 判断给定凭证是否为 EIAM 个人 API Token
func IsPersonalToken(token string) bool {
	return strings.HasPrefix(strings.TrimSpace(token), PersonalTokenPrefix)
}

// PersonalToken 租户内个人访问令牌领域模型（强绑定 UserID + 当前 TenantID）
type PersonalToken struct {
	ID          int64
	TenantID    int64
	UserID      int64
	Username    string // 运行时由 Verify 实时查询填充，不落库冗余
	Name        string
	TokenPrefix string
	TokenHash   string
	RawToken    string // 仅在创建时返回一次，不持久化
	ExpiresAt   int64  // 毫秒时间戳，0 表示永不过期
	Status      Status
	Ctime       int64
	Utime       int64
}
