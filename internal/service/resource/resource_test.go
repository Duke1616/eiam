package resource

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type fakeResourceRepo struct {
	repository.IResourceRepository
	menus map[int64]domain.Menu
}

func (f *fakeResourceRepo) GetMenu(ctx context.Context, id int64) (domain.Menu, error) {
	if m, ok := f.menus[id]; ok {
		return m, nil
	}
	return domain.Menu{}, errs.ErrDatabaseError
}

func (f *fakeResourceRepo) ListMenusByParentID(ctx context.Context, parentID int64) ([]domain.Menu, error) {
	var result []domain.Menu
	for _, m := range f.menus {
		if m.ParentID == parentID {
			result = append(result, m)
		}
	}
	return result, nil
}

func (f *fakeResourceRepo) UpdateMenuSort(ctx context.Context, id, parentID, sort int64) error {
	m, ok := f.menus[id]
	if ok {
		m.ParentID = parentID
		m.Sort = sort
		f.menus[id] = m
	}
	return nil
}

func (f *fakeResourceRepo) BatchUpdateMenuSort(ctx context.Context, items []domain.Menu) error {
	for _, item := range items {
		f.menus[item.ID] = item
	}
	return nil
}

func TestReorderMenuHierarchyProtection(t *testing.T) {
	testCases := []struct {
		name           string
		id             int64
		targetPid      int64
		targetPosition int64
		setupMenus     map[int64]domain.Menu
		expectedErr    error
	}{
		{
			name:           "禁止将自身设为父节点",
			id:             10,
			targetPid:      10,
			targetPosition: 0,
			setupMenus: map[int64]domain.Menu{
				10: {ID: 10, Name: "系统设置", ParentID: 0},
			},
			expectedErr: errs.ErrMenuSelfParent,
		},
		{
			name:           "禁止将父节点移动至直属子节点下产生闭环",
			id:             1,
			targetPid:      2,
			targetPosition: 0,
			setupMenus: map[int64]domain.Menu{
				1: {ID: 1, Name: "父目录", ParentID: 0},
				2: {ID: 2, Name: "子目录", ParentID: 1},
			},
			expectedErr: errs.ErrMenuCycleParent,
		},
		{
			name:           "禁止将祖先节点移动至深层后代节点下产生闭环",
			id:             1,
			targetPid:      3,
			targetPosition: 0,
			setupMenus: map[int64]domain.Menu{
				1: {ID: 1, Name: "根节点", ParentID: 0},
				2: {ID: 2, Name: "第一代子节点", ParentID: 1},
				3: {ID: 3, Name: "第二代孙节点", ParentID: 2},
			},
			expectedErr: errs.ErrMenuCycleParent,
		},
		{
			name:           "允许合法的同级移动",
			id:             2,
			targetPid:      0,
			targetPosition: 0,
			setupMenus: map[int64]domain.Menu{
				1: {ID: 1, Name: "菜单A", ParentID: 0, Sort: 1000},
				2: {ID: 2, Name: "菜单B", ParentID: 0, Sort: 2000},
			},
			expectedErr: nil,
		},
		{
			name:           "允许合法移动至另一个独立分支节点下",
			id:             3,
			targetPid:      2,
			targetPosition: 0,
			setupMenus: map[int64]domain.Menu{
				1: {ID: 1, Name: "分支A", ParentID: 0},
				2: {ID: 2, Name: "分支B", ParentID: 0},
				3: {ID: 3, Name: "分支A的子项", ParentID: 1},
			},
			expectedErr: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := &fakeResourceRepo{menus: tc.setupMenus}
			svc := NewResourceService(repo, nil, nil)

			err := svc.ReorderMenu(context.Background(), tc.id, tc.targetPid, tc.targetPosition)
			if tc.expectedErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tc.expectedErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

type fakeServiceRepo struct {
	repository.IServiceRepository
	services map[string]domain.Service
	nextID   int64
}

func (f *fakeServiceRepo) Create(ctx context.Context, s domain.Service) (int64, error) {
	f.nextID++
	s.ID = f.nextID
	f.services[s.Code] = s
	return s.ID, nil
}

func (f *fakeServiceRepo) GetByCode(ctx context.Context, code string) (domain.Service, error) {
	if s, ok := f.services[code]; ok {
		return s, nil
	}
	return domain.Service{}, errs.ErrDatabaseError
}

func (f *fakeServiceRepo) UpdateByCode(ctx context.Context, s domain.Service) error {
	existing := f.services[s.Code]
	existing.Name = s.Name
	existing.Description = s.Description
	f.services[s.Code] = existing
	return nil
}

func (f *fakeServiceRepo) DeleteByCode(ctx context.Context, code string) error {
	delete(f.services, code)
	return nil
}

func TestExternalServiceLifecycle(t *testing.T) {
	testCases := []struct {
		name         string
		action       func(svc IResourceService) error
		wantErr      bool
		errSubstr    string
		clearCache   bool
		deleteAssets bool
	}{
		{
			name: "成功注册外部服务并自动归类为 external",
			action: func(svc IResourceService) error {
				created, err := svc.RegisterExternalService(context.Background(), domain.Service{
					Code:        "ext_billing",
					Name:        "计费中心",
					Description: "私有计费系统",
				})
				if err != nil {
					return err
				}
				assert.Equal(t, domain.ServiceCategoryExternal, created.Category)
				return nil
			},
			wantErr: false,
		},
		{
			name: "禁止重复注册已存在的服务标识",
			action: func(svc IResourceService) error {
				_, err := svc.RegisterExternalService(context.Background(), domain.Service{
					Code: "ext_existing",
					Name: "重复服务",
				})
				return err
			},
			wantErr:   true,
			errSubstr: "已存在",
		},
		{
			name: "禁止使用平台核心服务保留字注册外部服务",
			action: func(svc IResourceService) error {
				_, err := svc.RegisterExternalService(context.Background(), domain.Service{
					Code: "eflow",
					Name: "冒充工单",
				})
				return err
			},
			wantErr:   true,
			errSubstr: "保留字",
		},
		{
			name: "禁止修改平台内置服务",
			action: func(svc IResourceService) error {
				return svc.UpdateExternalService(context.Background(), domain.Service{
					Code: "cmdb",
					Name: "被篡改",
				})
			},
			wantErr:   true,
			errSubstr: "不允许通过外部接口修改",
		},
		{
			name:       "允许修改外部服务",
			clearCache: true,
			action: func(svc IResourceService) error {
				return svc.UpdateExternalService(context.Background(), domain.Service{
					Code:        "ext_existing",
					Name:        "更新后的名称",
					Description: "更新描述",
				})
			},
			wantErr: false,
		},
		{
			name: "禁止删除平台内置服务",
			action: func(svc IResourceService) error {
				return svc.DeleteExternalService(context.Background(), "cmdb")
			},
			wantErr:   true,
			errSubstr: "不允许删除",
		},
		{
			name:         "允许删除外部服务",
			clearCache:   true,
			deleteAssets: true,
			action: func(svc IResourceService) error {
				return svc.DeleteExternalService(context.Background(), "ext_existing")
			},
			wantErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			svcRepo := &fakeServiceRepo{
				services: map[string]domain.Service{
					"cmdb":         {ID: 1, Code: "cmdb", Name: "资产管理", Category: domain.ServiceCategoryPlatform},
					"ext_existing": {ID: 2, Code: "ext_existing", Name: "已有外部服务", Category: domain.ServiceCategoryExternal},
				},
				nextID: 10,
			}
			ctrl := gomock.NewController(t)
			permRepo := repomocks.NewMockIPermissionRepository(ctrl)
			resRepo := repomocks.NewMockIResourceRepository(ctrl)
			if tc.deleteAssets {
				permRepo.EXPECT().Transaction(gomock.Any(), gomock.Any()).
					DoAndReturn(func(ctx context.Context, fn func(context.Context) error) error {
						return fn(ctx)
					})
				permRepo.EXPECT().PhysicalClearService(gomock.Any(), "ext_existing", "").Return(nil)
				resRepo.EXPECT().DeleteAPIsByServiceAndURNs(gomock.Any(), "ext_existing", "", gomock.Nil()).Return(nil)
			}
			if tc.clearCache {
				permRepo.EXPECT().ClearAllPermissionCaches(gomock.Any()).Return(nil)
			}
			svc := NewResourceService(resRepo, svcRepo, permRepo)
			err := tc.action(svc)
			if tc.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errSubstr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
