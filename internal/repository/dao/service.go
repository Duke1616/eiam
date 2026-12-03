package dao

import (
	"context"
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Service 逻辑服务表 (元数据)
type Service struct {
	Id          int64  `gorm:"type:bigint;primaryKey;autoIncrement;comment:'服务ID'"`
	Code        string `gorm:"type:varchar(64);not null;uniqueIndex:uniq_idx_service_code;comment:'服务唯一码'"`
	Name        string `gorm:"type:varchar(128);not null;comment:'展示名称'"`
	Category    string `gorm:"type:varchar(32);not null;default:'platform';index:idx_service_category;comment:'服务分类: platform-平台内置 external-外部接入'"`
	TenantId    int64  `gorm:"type:bigint;not null;default:1;comment:'归属租户ID'"`
	Description string `gorm:"type:text;comment:'服务描述'"`
	Ctime       int64  `gorm:"type:bigint;not null;comment:'创建时间'"`
	Utime       int64  `gorm:"type:bigint;not null;comment:'更新时间'"`
}

// IServiceDAO 服务目录数据访问接口
type IServiceDAO interface {
	// BatchUpsert 批量写入或更新服务目录
	BatchUpsert(ctx context.Context, services []Service) error
	// Create 新增单个服务记录
	Create(ctx context.Context, service Service) (int64, error)
	// UpdateByCode 根据服务唯一码更新展示名称与描述
	UpdateByCode(ctx context.Context, service Service) error
	// DeleteByCode 根据服务唯一码删除服务记录
	DeleteByCode(ctx context.Context, code string) error
	// ListAll 查询全部服务记录
	ListAll(ctx context.Context) ([]Service, error)
	// GetByCode 根据服务唯一码查询服务记录
	GetByCode(ctx context.Context, code string) (Service, error)
}

type ServiceDAO struct {
	db *gorm.DB
}

func NewServiceDAO(db *gorm.DB) IServiceDAO {
	return &ServiceDAO{db: db}
}

func (d *ServiceDAO) BatchUpsert(ctx context.Context, services []Service) error {
	if len(services) == 0 {
		return nil
	}

	now := time.Now().UnixMilli()
	for i := range services {
		if services[i].Category == "" {
			services[i].Category = "platform"
		}
		if services[i].TenantId <= 0 {
			services[i].TenantId = ctxutil.SystemTenantID
		}
		services[i].Ctime = now
		services[i].Utime = now
	}

	return d.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "code"}},
		DoUpdates: clause.AssignmentColumns([]string{"name", "category", "tenant_id", "description", "utime"}),
	}).Create(&services).Error
}

// Create 新增单个服务记录
func (d *ServiceDAO) Create(ctx context.Context, service Service) (int64, error) {
	now := time.Now().UnixMilli()
	if service.Category == "" {
		service.Category = "platform"
	}
	if service.TenantId <= 0 {
		service.TenantId = ctxutil.SystemTenantID
	}
	service.Ctime = now
	service.Utime = now

	if err := d.db.WithContext(ctx).Create(&service).Error; err != nil {
		return 0, err
	}
	return service.Id, nil
}

func (d *ServiceDAO) UpdateByCode(ctx context.Context, service Service) error {
	updates := map[string]any{
		"name":        service.Name,
		"description": service.Description,
		"utime":       time.Now().UnixMilli(),
	}
	return d.db.WithContext(ctx).Model(&Service{}).
		Where("code = ?", service.Code).
		Updates(updates).Error
}

func (d *ServiceDAO) DeleteByCode(ctx context.Context, code string) error {
	return d.db.WithContext(ctx).Where("code = ?", code).Delete(&Service{}).Error
}

func (d *ServiceDAO) ListAll(ctx context.Context) ([]Service, error) {
	var res []Service
	err := d.db.WithContext(ctx).Find(&res).Error
	return res, err
}

func (d *ServiceDAO) GetByCode(ctx context.Context, code string) (Service, error) {
	var res Service
	err := d.db.WithContext(ctx).Where("code = ?", code).First(&res).Error
	return res, err
}
