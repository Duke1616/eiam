package authz

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestValidateServiceOwnership(t *testing.T) {
	testCases := []struct {
		name     string
		actions  []string
		services []domain.Service
		wantErr  error
	}{
		{
			name:    "空动作列表直接放行",
			actions: nil,
		},
		{
			name:     "动作所属服务均在可见目录内",
			actions:  []string{"headscale:node:view", "iam:user:view"},
			services: []domain.Service{{Code: "headscale"}, {Code: "iam"}},
		},
		{
			name:     "动作所属服务不在可见目录内",
			actions:  []string{"crm:customer:view"},
			services: []domain.Service{{Code: "headscale"}},
			wantErr:  errs.ErrServiceNotVisible,
		},
		{
			name:     "混合动作中命中越权服务",
			actions:  []string{"headscale:node:view", "crm:customer:view"},
			services: []domain.Service{{Code: "headscale"}},
			wantErr:  errs.ErrServiceNotVisible,
		},
		{
			name:     "通配动作不做归属判定",
			actions:  []string{"*"},
			services: []domain.Service{{Code: "headscale"}},
		},
		{
			name:     "无服务前缀的动作不做归属判定",
			actions:  []string{"p1"},
			services: []domain.Service{{Code: "headscale"}},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			svcRepo := repomocks.NewMockIServiceRepository(ctrl)
			svcRepo.EXPECT().ListAll(gomock.Any()).Return(tc.services, nil).AnyTimes()

			checker := NewBoundaryChecker(repomocks.NewMockIPermissionRepository(ctrl), svcRepo)
			err := checker.ValidateServiceOwnership(context.Background(), tc.actions)

			if tc.wantErr == nil {
				require.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}
