package permission

import "github.com/Duke1616/eiam/pkg/pbac"

type Permission struct {
	ID                 int64                    `json:"id"`
	Service            string                   `json:"service"`
	Group              string                   `json:"group"`
	Code               string                   `json:"code"`
	Name               string                   `json:"name"`
	HasMenu            bool                     `json:"has_menu"`
	MenuURNs           []string                 `json:"menu_urns"`
	AccessScopePresets []pbac.AccessScopePreset `json:"access_scope_presets,omitempty"`
}

// Manifest 权限清单，用于前端归一化管理逻辑能力项
type Manifest struct {
	Actions  []Permission             `json:"actions"`
	Services []ServicePermissionEntry `json:"services"`
}

type ServicePermissionEntry struct {
	Code     string  `json:"code"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Entries  []Entry `json:"entries"`
}

type Entry struct {
	Name     string   `json:"name"`
	Actions  []string `json:"actions,omitempty"`
	Children []Entry  `json:"children,omitempty"`
}

type BindResourcesRequest struct {
	PermID   int64    `json:"perm_id" binding:"required"`
	PermCode string   `json:"perm_code" binding:"required"`
	ResURNs  []string `json:"res_urns" binding:"required"`
}

type AssignRoleRequest struct {
	UserID   int64  `json:"user_id" binding:"required"`
	RoleCode string `json:"role_code" binding:"required"`
}

type AttachPolicyReq struct {
	RoleCode string `json:"role_code"`
	PolyCode string `json:"poly_code"`
}

type CheckPolicyReq struct {
	IncludeIdentity bool   `json:"include_identity,omitempty"`
	RequireBinding  bool   `json:"require_binding,omitempty"`
	Service         string `json:"service"`
	Path            string `json:"path"`
	Method          string `json:"method"`
}

type AuthorizeResult = pbac.Decision

// VerifiedIdentity 是 EIAM 从请求凭据解析出的真实身份。
type VerifiedIdentity struct {
	UID      int64  `json:"uid"`
	TenantID string `json:"tenant_id"`
	Username string `json:"username"`
}

// CheckPolicyResp 统一权限判定与审计指令响应体
type CheckPolicyResp struct {
	pbac.Decision
	Audit    bool              `json:"audit"`
	Identity *VerifiedIdentity `json:"identity,omitempty"`
}

type Menu struct {
	ID        int64  `json:"id"`
	ParentID  int64  `json:"parent_id"`
	Name      string `json:"name"`
	Path      string `json:"path"`
	Component string `json:"component"`
	Redirect  string `json:"redirect"`
	Meta      Meta   `json:"meta"`
	Children  []Menu `json:"children,omitempty"`
}

type Meta struct {
	Title       string   `json:"title"`
	Icon        string   `json:"icon"`
	IsHidden    bool     `json:"is_hidden"`
	IsKeepAlive bool     `json:"is_keepalive"`
	IsAffix     bool     `json:"is_affix"`
	Platforms   []string `json:"platforms"`
}

type AuthorizationQueryReq struct {
	Offset  int64  `json:"offset"`
	Limit   int64  `json:"limit"`
	Keyword string `json:"keyword"`
	SubType string `json:"sub_type"` // user, role, group
	ObjType string `json:"obj_type"` // role, policy
}

type AuthorizationResp struct {
	Total          int64           `json:"total"`
	Authorizations []Authorization `json:"authorizations"`
}

type Authorization struct {
	ID          int64  `json:"id"`
	Subject     string `json:"subject"`
	Target      string `json:"target"`
	SubType     string `json:"sub_type"`
	ObjType     string `json:"obj_type"`
	SubjectName string `json:"subject_name"`
	TargetName  string `json:"target_name"`
	Note        string `json:"note"`
	Scope       string `json:"scope"`
	Ctime       int64  `json:"ctime"`
}
type SearchSubjectsReq struct {
	Keyword string `json:"keyword"`
	SubType string `json:"sub_type"`
	Offset  int64  `json:"offset"`
	Limit   int64  `json:"limit"`
}

type SearchSubjectsResp struct {
	Total    int64     `json:"total"`
	Subjects []Subject `json:"subjects"`
}

type Subject struct {
	Type string `json:"type"`
	Id   string `json:"id"`
	Name string `json:"name"`
	Desc string `json:"desc"`
}

type QueryMenusByURNsReq struct {
	URNs []string `json:"urns" binding:"required"`
}
