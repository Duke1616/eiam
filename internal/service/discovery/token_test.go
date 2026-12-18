package discovery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestGenerateToken(t *testing.T) {
	errNotFound := errors.New("record not found")

	testCases := []struct {
		name        string
		serviceName string
		tid         int64
		svc         domain.Service
		svcErr      error
		expectStore bool
		wantErrIs   error
		wantErr     bool
	}{
		{
			name:        "空服务标识直接拒绝",
			serviceName: "   ",
			tid:         2,
			wantErr:     true,
		},
		{
			name:        "服务未登记直接拒绝",
			serviceName: "headscale",
			tid:         2,
			svcErr:      errNotFound,
			wantErr:     true,
		},
		{
			name:        "系统租户可为平台服务签发",
			serviceName: "cmdb",
			tid:         ctxutil.SystemTenantID,
			svc:         domain.Service{Code: "cmdb", Category: domain.ServiceCategoryPlatform, TenantID: ctxutil.SystemTenantID},
			expectStore: true,
		},
		{
			name:        "租户可为自有外部服务签发",
			serviceName: "headscale",
			tid:         2,
			svc:         domain.Service{Code: "headscale", Category: domain.ServiceCategoryExternal, TenantID: 2},
			expectStore: true,
		},
		{
			name:        "租户禁止为平台服务签发",
			serviceName: "cmdb",
			tid:         2,
			svc:         domain.Service{Code: "cmdb", Category: domain.ServiceCategoryPlatform, TenantID: ctxutil.SystemTenantID},
			wantErrIs:   errs.ErrServiceNotVisible,
			wantErr:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			svcRepo := repomocks.NewMockIServiceRepository(ctrl)
			svcRepo.EXPECT().GetByCode(gomock.Any(), gomock.Any()).Return(tc.svc, tc.svcErr).AnyTimes()

			keyRepo := repomocks.NewMockITenantKeyRepository(ctrl)
			if tc.expectStore {
				keyRepo.EXPECT().Create(gomock.Any(), gomock.Any()).Return(int64(1), nil).Times(1)
			}

			svc := NewTokenService(keyRepo, svcRepo)
			token, err := svc.GenerateToken(ctxutil.WithTenantID(context.Background(), tc.tid), tc.serviceName)

			if tc.wantErr {
				require.Error(t, err)
				if tc.wantErrIs != nil {
					assert.ErrorIs(t, err, tc.wantErrIs)
				}
				assert.Empty(t, token)
				return
			}

			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(token, "eiam_sct_"), "令牌必须带专属前缀")
		})
	}
}
