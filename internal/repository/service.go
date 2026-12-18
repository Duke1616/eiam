package repository

import (
	"context"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/samber/lo"
)

// IServiceRepository 服务目录仓储接口
//
//go:generate mockgen -package=repomocks -destination=./mocks/service.mock.go github.com/Duke1616/eiam/internal/repository IServiceRepository
type IServiceRepository interface {
	// BatchSave 批量保存或更新服务元数据
	BatchSave(ctx context.Context, services []domain.Service) error
	// Create 创建单个服务记录
	Create(ctx context.Context, service domain.Service) (int64, error)
	// UpdateByCode 根据服务标识更新展示名称与描述
	UpdateByCode(ctx context.Context, service domain.Service) error
	// DeleteByCode 根据服务标识删除服务记录
	DeleteByCode(ctx context.Context, code string) error
	// ListAll 查询全量已登记的服务
	ListAll(ctx context.Context) ([]domain.Service, error)
	// GetByCode 根据服务标识获取服务详情
	GetByCode(ctx context.Context, code string) (domain.Service, error)
}

type ServiceRepository struct {
	dao dao.IServiceDAO
}

func NewServiceRepository(dao dao.IServiceDAO) IServiceRepository {
	return &ServiceRepository{dao: dao}
}

func (r *ServiceRepository) BatchSave(ctx context.Context, services []domain.Service) error {
	daoServices := lo.Map(services, func(s domain.Service, _ int) dao.Service {
		return r.toEntity(s)
	})
	return r.dao.BatchUpsert(ctx, daoServices)
}

func (r *ServiceRepository) Create(ctx context.Context, s domain.Service) (int64, error) {
	return r.dao.Create(ctx, r.toEntity(s))
}

func (r *ServiceRepository) UpdateByCode(ctx context.Context, s domain.Service) error {
	return r.dao.UpdateByCode(ctx, dao.Service{
		Code:        s.Code,
		Name:        s.Name,
		Description: s.Description,
	})
}

func (r *ServiceRepository) DeleteByCode(ctx context.Context, code string) error {
	return r.dao.DeleteByCode(ctx, code)
}

func (r *ServiceRepository) ListAll(ctx context.Context) ([]domain.Service, error) {
	list, err := r.dao.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	return lo.Map(list, func(s dao.Service, _ int) domain.Service {
		return r.toDomain(s)
	}), nil
}

func (r *ServiceRepository) GetByCode(ctx context.Context, code string) (domain.Service, error) {
	s, err := r.dao.GetByCode(ctx, code)
	if err != nil {
		return domain.Service{}, err
	}
	return r.toDomain(s), nil
}

func (r *ServiceRepository) toEntity(s domain.Service) dao.Service {
	return dao.Service{
		Code:        s.Code,
		Name:        s.Name,
		Category:    lo.CoalesceOrEmpty(s.Category, domain.ServiceCategoryPlatform),
		TenantId:    s.TenantID,
		Description: s.Description,
	}
}

func (r *ServiceRepository) toDomain(s dao.Service) domain.Service {
	return domain.Service{
		ID:          s.Id,
		Code:        s.Code,
		Name:        s.Name,
		Category:    lo.CoalesceOrEmpty(s.Category, domain.ServiceCategoryPlatform),
		TenantID:    s.TenantId,
		Description: s.Description,
		Ctime:       s.Ctime,
		Utime:       s.Utime,
	}
}
