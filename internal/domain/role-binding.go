package domain

type RoleBinding struct {
	ID         int64
	TenantID   int64
	SubjectURN string
	TargetURN  string
}
