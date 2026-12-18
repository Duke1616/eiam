package dao

import (
	"context"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/pkg/gormx"
	"github.com/Duke1616/eiam/pkg/sqlx"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Policy 权限策略持久化实体
type Policy struct {
	Id       int64                               `gorm:"type:bigint;primaryKey;autoIncrement;comment:'策略ID'"`
	TenantId int64                               `gorm:"type:bigint;not null;default:0;uniqueIndex:uniq_tenant_policy_code;index:idx_tenant_policy;comment:'租户ID，0为系统全局策略'" eiam:"shared:type=1"`
	Name     string                              `gorm:"type:varchar(255);not null;comment:'策略显示名称'"`
	Code     string                              `gorm:"type:varchar(255);not null;uniqueIndex:uniq_tenant_policy_code;comment:'策略唯一标识码'"`
	Desc     string                              `gorm:"type:varchar(512);not null;default:'';comment:'策略描述信息'"`
	Type     uint8                               `gorm:"type:tinyint;not null;default:1;comment:'策略类型: 1-系统预设, 2-自定义'"`
	Document sqlx.JSONColumn[[]domain.Statement] `gorm:"type:json;not null;comment:'策略语句文档的内容'"`
	Ctime    int64                               `gorm:"comment:'创建时间'"`
	Utime    int64                               `gorm:"comment:'更新时间'"`
}

// PolicyAssignment 策略分配关联表 (支持用户和角色统一授权)
type PolicyAssignment struct {
	Id         int64  `gorm:"primaryKey;autoIncrement"`
	TenantId   int64  `gorm:"type:bigint;not null;uniqueIndex:uniq_subject_policy;comment:'租户ID'"`
	SubType    string `gorm:"type:varchar(20);not null;uniqueIndex:uniq_subject_policy;comment:'主体类型: user, role, group'"`
	SubCode    string `gorm:"type:varchar(255);not null;uniqueIndex:uniq_subject_policy;comment:'主体标识 (用户名或角色代码)'"`
	PolicyCode string `gorm:"type:varchar(255);not null;uniqueIndex:uniq_subject_policy;comment:'策略代码'"`
	Ctime      int64
}

// BatchBindResult 批量绑定结果元数据
type BatchBindResult struct {
	Total    int64 // 预期处理总数
	Inserted int64 // 实际新插入的数量
	Ignored  int64 // 因冲突被忽略的数量
}

// IPolicyDAO 权限策略数据库操作接口
//
//go:generate mockgen -package=daomocks -destination=./mocks/policy.mock.go github.com/Duke1616/eiam/internal/repository/dao IPolicyDAO
type IPolicyDAO interface {
	// Insert 插入新的策略文档
	Insert(ctx context.Context, p Policy) (int64, error)
	// GetByCode 根据策略标识码获取策略详情
	GetByCode(ctx context.Context, code string) (Policy, error)
	// List 分页获取策略
	List(ctx context.Context, offset, limit int64) ([]Policy, error)
	// Count 统计策略总数
	Count(ctx context.Context) (int64, error)
	// Search 关键词与类型搜索
	Search(ctx context.Context, offset, limit int64, keyword string, policyType uint8) ([]Policy, error)
	// CountBySearch 关键词与类型搜索总数
	CountBySearch(ctx context.Context, keyword string, policyType uint8) (int64, error)
	// Update 更新策略详情
	Update(ctx context.Context, p Policy) error
	// Bind 建立主体与策略的关联关系 (幂等)
	Bind(ctx context.Context, subType, subCode, policyCode string) error
	// Unbind 解除主体与策略的关联关系
	Unbind(ctx context.Context, subType, subCode, policyCode string) error
	// DeleteAssignmentsBySubject 跨租户删除指定主体的全量策略分配关系
	DeleteAssignmentsBySubject(ctx context.Context, subType, subCode string) error
	// GetCodesBySubject 获取指定主体关联的所有策略代码列表
	GetCodesBySubject(ctx context.Context, subType, subCode string) ([]string, error)
	// GetCodesBySubjectWithPagination 分页获取指定主体关联的策略代码列表
	GetCodesBySubjectWithPagination(ctx context.Context, subType, subCode string, offset, limit int64) ([]string, int64, error)
	// GetAttachedPoliciesWithFilter 联表分页获取指定主体关联的策略详情，支持关键词与类型过滤
	GetAttachedPoliciesWithFilter(ctx context.Context, subType, subCode string, offset, limit int64, keyword string, policyType uint8) ([]Policy, int64, error)
	// GetCodesBySubjects 批量获取多个主体代码关联的所有策略映射
	GetCodesBySubjects(ctx context.Context, subjects []domain.Subject) ([]PolicyAssignment, error)
	// GetByCodes 批量获取策略详情
	GetByCodes(ctx context.Context, codes []string) ([]Policy, error)
	// GetByTypes 按类型批量获取策略详情
	GetByTypes(ctx context.Context, types []domain.PolicyType) ([]Policy, error)
	// ListAssignments 分页获取策略分配关系
	ListAssignments(ctx context.Context, offset, limit int64, subType string, keyword string, policyType uint8) ([]PolicyAssignment, int64, error)
	// BatchBind 批量绑定策略到多个主体
	BatchBind(ctx context.Context, assignments []PolicyAssignment) (BatchBindResult, error)
	// BatchUnbind 批量解绑策略
	BatchUnbind(ctx context.Context, assignments []PolicyAssignment) (int64, error)
	// CountAssignmentsByPolicyCodes 批量获取策略关联的数量
	CountAssignmentsByPolicyCodes(ctx context.Context, codes []string) (map[string]int64, error)
	// Delete 删除策略
	Delete(ctx context.Context, code string) error
	// BatchDelete 批量删除策略
	BatchDelete(ctx context.Context, codes []string) error
}

type policyDAO struct {
	db *gorm.DB
}

func NewPolicyDAO(db *gorm.DB) IPolicyDAO {
	return &policyDAO{db: db}
}

func (d *policyDAO) Insert(ctx context.Context, p Policy) (int64, error) {
	now := time.Now().UnixMilli()
	p.Ctime = now
	p.Utime = now
	err := d.db.WithContext(ctx).Create(&p).Error
	return p.Id, err
}

func (d *policyDAO) GetByCode(ctx context.Context, code string) (Policy, error) {
	var p Policy
	err := d.db.WithContext(ctx).Where("code = ?", code).First(&p).Error
	return p, err
}

func (d *policyDAO) List(ctx context.Context, offset, limit int64) ([]Policy, error) {
	var ps []Policy
	err := d.db.WithContext(ctx).Model(&Policy{}).
		Offset(int(offset)).Limit(int(limit)).Find(&ps).Error
	return ps, err
}

func (d *policyDAO) Count(ctx context.Context) (int64, error) {
	var total int64
	err := d.db.WithContext(ctx).Model(&Policy{}).Count(&total).Error
	return total, err
}

func (d *policyDAO) Search(ctx context.Context, offset, limit int64, keyword string, policyType uint8) ([]Policy, error) {
	var ps []Policy
	query := d.db.WithContext(ctx).Model(&Policy{})
	if keyword != "" {
		query = query.Where("name LIKE ? OR code LIKE ?", "%"+keyword+"%", "%"+keyword+"%")
	}
	if policyType != 0 {
		query = query.Where("type = ?", policyType)
	}
	err := query.Offset(int(offset)).Limit(int(limit)).Find(&ps).Error
	return ps, err
}

func (d *policyDAO) CountBySearch(ctx context.Context, keyword string, policyType uint8) (int64, error) {
	var total int64
	query := d.db.WithContext(ctx).Model(&Policy{})
	if keyword != "" {
		query = query.Where("name LIKE ? OR code LIKE ?", "%"+keyword+"%", "%"+keyword+"%")
	}
	if policyType != 0 {
		query = query.Where("type = ?", policyType)
	}
	err := query.Count(&total).Error
	return total, err
}

func (d *policyDAO) Update(ctx context.Context, p Policy) error {
	return d.db.WithContext(ctx).Model(&Policy{}).
		Where("code = ?", p.Code).
		Select("name", "desc", "document", "utime").
		Updates(Policy{
			Name:     p.Name,
			Desc:     p.Desc,
			Document: p.Document,
			Utime:    time.Now().UnixMilli(),
		}).Error
}

func (d *policyDAO) GetCodesBySubjects(ctx context.Context, subjects []domain.Subject) ([]PolicyAssignment, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	// 使用元组 IN 查询，更优雅且性能更好
	values := make([][]any, len(subjects))
	for i, sub := range subjects {
		values[i] = []any{sub.Type, sub.ID}
	}

	var assignments []PolicyAssignment
	err := d.db.WithContext(ctx).
		Model(&PolicyAssignment{}).
		Where("(sub_type, sub_code) IN ?", values).
		Find(&assignments).Error

	return assignments, err
}

func (d *policyDAO) Bind(ctx context.Context, subType, subCode, policyCode string) error {
	bind := func(ctx context.Context) error {
		assignment := PolicyAssignment{SubType: subType, SubCode: subCode, PolicyCode: policyCode}
		return transactionDB(ctx, d.db).Where(assignment).
			Attrs(PolicyAssignment{Ctime: time.Now().UnixMilli()}).FirstOrCreate(&assignment).Error
	}
	if subType == domain.SubjectTypeUser {
		return withActiveUsers(ctx, d.db, []string{subCode}, bind)
	}
	return bind(ctx)

}

func (d *policyDAO) Unbind(ctx context.Context, subType, subCode, policyCode string) error {
	return d.db.WithContext(ctx).
		Where("sub_type = ? AND sub_code = ? AND policy_code = ?", subType, subCode, policyCode).
		Delete(&PolicyAssignment{}).Error
}

// DeleteAssignmentsBySubject 删除账号时使用，显式提权跨租户清理，否则同名账号重建后会继承旧策略
func (d *policyDAO) DeleteAssignmentsBySubject(ctx context.Context, subType, subCode string) error {
	ctx = gormx.IgnoreTenantContext(ctx)
	return transactionDB(ctx, d.db).
		Where("sub_type = ? AND sub_code = ?", subType, subCode).
		Delete(&PolicyAssignment{}).Error
}

func (d *policyDAO) GetCodesBySubjectWithPagination(ctx context.Context, subType, subCode string, offset, limit int64) ([]string, int64, error) {
	var (
		codes []string
		total int64
	)
	query := d.db.WithContext(ctx).Model(&PolicyAssignment{}).
		Where("sub_type = ? AND sub_code = ?", subType, subCode)

	err := query.Count(&total).Error
	if err != nil || total == 0 {
		return nil, 0, err
	}

	err = query.Offset(int(offset)).Limit(int(limit)).Pluck("policy_code", &codes).Error
	return codes, total, err
}

func (d *policyDAO) GetCodesBySubject(ctx context.Context, subType, subCode string) ([]string, error) {
	var codes []string
	err := d.db.WithContext(ctx).
		Model(&PolicyAssignment{}).
		Where("sub_type = ? AND sub_code = ?", subType, subCode).
		Pluck("policy_code", &codes).Error
	return codes, err
}

func (d *policyDAO) GetAttachedPoliciesWithFilter(ctx context.Context, subType, subCode string, offset, limit int64, keyword string, policyType uint8) ([]Policy, int64, error) {
	var (
		ps    []Policy
		total int64
	)

	// 1. 构造关联子查询：获取主体关联该策略的时间 (ctime)
	subQueryExpr := d.db.WithContext(ctx).Model(&PolicyAssignment{}).
		Select("CAST(ctime AS SIGNED)").
		Where("policy_assignment.policy_code = policy.code").
		Where("policy_assignment.sub_type = ? AND policy_assignment.sub_code = ?", subType, subCode)

	// 2. 构造过滤子查询：获取该主体关联的所有策略代码
	filterSubQuery := d.db.WithContext(ctx).Model(&PolicyAssignment{}).
		Select("policy_code").
		Where("sub_type = ? AND sub_code = ?", subType, subCode)

	// 3. 主查询：构建基础过滤查询（不带 Select 关联子查询，专用于 Count 计算）
	baseQuery := d.db.WithContext(ctx).Model(&Policy{}).
		Where("code IN (?)", filterSubQuery)

	if keyword != "" {
		baseQuery = baseQuery.Where("(name LIKE ? OR code LIKE ?)", "%"+keyword+"%", "%"+keyword+"%")
	}
	if policyType != 0 {
		baseQuery = baseQuery.Where("type = ?", policyType)
	}

	err := baseQuery.Count(&total).Error
	if err != nil || total == 0 {
		return nil, 0, err
	}

	// 4. 将关联子查询结果注入 Select 字段，执行具体的分页与 Order 详情获取
	err = baseQuery.Select("*, (?) AS ctime", subQueryExpr).
		Offset(int(offset)).Limit(int(limit)).
		Order("ctime DESC").Find(&ps).Error

	return ps, total, err
}

func (d *policyDAO) GetByCodes(ctx context.Context, codes []string) ([]Policy, error) {
	var policies []Policy
	if len(codes) == 0 {
		return policies, nil
	}
	err := d.db.WithContext(ctx).
		Where("code IN ?", codes).
		Find(&policies).Error
	return policies, err
}

func (d *policyDAO) GetByTypes(ctx context.Context, types []domain.PolicyType) ([]Policy, error) {
	var policies []Policy
	if len(types) == 0 {
		return policies, nil
	}
	err := d.db.WithContext(ctx).
		Where("type IN ?", types).
		Find(&policies).Error
	return policies, err
}

func (d *policyDAO) ListAssignments(
	ctx context.Context,
	offset, limit int64,
	subType string,
	keyword string,
	policyType uint8,
) ([]PolicyAssignment, int64, error) {

	var (
		assignments []PolicyAssignment
		total       int64
	)

	query := d.db.WithContext(ctx).
		Model(&PolicyAssignment{})

	if policyType != 0 {
		policySubQuery := d.db.WithContext(ctx).
			Model(&Policy{}).
			Select("1").
			Where("policy.code = policy_assignment.policy_code").
			Where("policy.tenant_id = policy_assignment.tenant_id").
			Where("policy.type = ?", policyType)

		query = query.Where("EXISTS (?)", policySubQuery)
	}

	if subType != "" {
		query = query.Where("policy_assignment.sub_type = ?", subType)
	}

	if keyword != "" {
		like := "%" + keyword + "%"
		query = query.Where(
			"(policy_assignment.sub_code LIKE ? OR policy_assignment.policy_code LIKE ?)",
			like,
			like,
		)
	}

	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	if limit == 0 || offset >= total {
		return nil, total, nil
	}
	err := query.Order("id DESC").Offset(int(offset)).Limit(int(limit)).Find(&assignments).Error

	return assignments, total, err
}

func (d *policyDAO) BatchBind(ctx context.Context, assignments []PolicyAssignment) (BatchBindResult, error) {
	if len(assignments) == 0 {
		return BatchBindResult{}, nil
	}

	var usernames []string
	now := time.Now().UnixMilli()
	for i := range assignments {
		assignments[i].Ctime = now
		if assignments[i].SubType == domain.SubjectTypeUser {
			usernames = append(usernames, assignments[i].SubCode)
		}
	}

	var result BatchBindResult
	err := withActiveUsers(ctx, d.db, usernames, func(ctx context.Context) error {
		created := transactionDB(ctx, d.db).Clauses(clause.OnConflict{DoNothing: true}).CreateInBatches(assignments, 100)
		if created.Error != nil {
			return created.Error
		}
		result = BatchBindResult{Total: int64(len(assignments)), Inserted: created.RowsAffected, Ignored: int64(len(assignments)) - created.RowsAffected}
		return nil
	})
	return result, err
}

func (d *policyDAO) BatchUnbind(ctx context.Context, assignments []PolicyAssignment) (int64, error) {
	if len(assignments) == 0 {
		return 0, nil
	}

	// 构造元组 (sub_type, sub_code, policy_code) 用于批量删除
	values := make([][]any, len(assignments))
	for i, a := range assignments {
		values[i] = []any{a.SubType, a.SubCode, a.PolicyCode}
	}

	result := d.db.WithContext(ctx).
		Where("(sub_type, sub_code, policy_code) IN ?", values).
		Delete(&PolicyAssignment{})

	return result.RowsAffected, result.Error
}

func (d *policyDAO) CountAssignmentsByPolicyCodes(ctx context.Context, codes []string) (map[string]int64, error) {
	if len(codes) == 0 {
		return make(map[string]int64), nil
	}

	type resultStruct struct {
		PolicyCode string `gorm:"column:policy_code"`
		Count      int64  `gorm:"column:count"`
	}

	var rs []resultStruct
	// 使用 Find 替代 Scan，确保经过 GORM 插件（如多租户隔离）的处理
	err := d.db.WithContext(ctx).Model(&PolicyAssignment{}).
		Select("policy_code, COUNT(*) as count").
		Where("policy_code IN ?", codes).
		Group("policy_code").
		Find(&rs).Error

	if err != nil {
		return nil, err
	}

	res := make(map[string]int64, len(rs))
	for _, r := range rs {
		res[r.PolicyCode] = r.Count
	}
	return res, nil
}

func (d *policyDAO) Delete(ctx context.Context, code string) error {
	return d.db.WithContext(ctx).Where("code = ?", code).Delete(&Policy{}).Error
}

func (d *policyDAO) BatchDelete(ctx context.Context, codes []string) error {
	if len(codes) == 0 {
		return nil
	}
	return d.db.WithContext(ctx).Where("code IN ?", codes).Delete(&Policy{}).Error
}
