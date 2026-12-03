package domain

const (
	// ServiceCategoryPlatform 平台内置核心服务（如 iam, cmdb, ticket/eflow, task/etask, alert）
	ServiceCategoryPlatform = "platform"
	// ServiceCategoryExternal 外部接入的私有业务服务
	ServiceCategoryExternal = "external"
)

// Service 逻辑服务定义 (Namespace)
type Service struct {
	ID          int64  `json:"id"`
	Code        string `json:"code"`        // 唯一标识，如 "iam"
	Name        string `json:"name"`        // 友好显示名，如 "身份访问管理"
	Category    string `json:"category"`    // 服务分类：platform / external
	TenantID    int64  `json:"tenant_id"`   // 归属租户ID（默认 1 表示系统根租户）
	Description string `json:"description"` // 描述
	Ctime       int64  `json:"ctime"`
	Utime       int64  `json:"utime"`
}

// IsPlatform 判断是否为平台内置服务
func (s Service) IsPlatform() bool {
	return s.Category == "" || s.Category == ServiceCategoryPlatform
}
