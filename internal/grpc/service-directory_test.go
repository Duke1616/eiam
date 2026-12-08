package grpc

import (
	"context"
	"testing"

	servicev1 "github.com/Duke1616/eiam/api/proto/gen/eiam/service/v1"
	"github.com/Duke1616/eiam/internal/domain"
	resourcemocks "github.com/Duke1616/eiam/internal/service/resource/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

func TestResolveService(t *testing.T) {
	testCases := []struct {
		name   string
		tenant int64
		code   string
		found  domain.Service
		err    error
		want   codes.Code
	}{
		{name: "无租户上下文", code: "headscale", want: codes.Unauthenticated},
		{name: "未指定服务码", tenant: 7, want: codes.InvalidArgument},
		{name: "本租户服务", tenant: 7, code: "headscale", found: domain.Service{ID: 42, TenantID: 7, Category: domain.ServiceCategoryExternal}},
		{name: "其他租户的外部服务", tenant: 7, code: "headscale", found: domain.Service{ID: 42, TenantID: 8, Category: domain.ServiceCategoryExternal}, want: codes.NotFound},
		{name: "各租户可查询平台服务", tenant: 7, code: "platform", found: domain.Service{ID: 43, TenantID: 1, Category: domain.ServiceCategoryPlatform}},
		{name: "服务不存在", tenant: 7, code: "missing", err: gorm.ErrRecordNotFound, want: codes.NotFound},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			resources := resourcemocks.NewMockIResourceService(gomock.NewController(t))
			ctx := context.Background()
			if tc.tenant > 0 {
				ctx = ctxutil.WithTenantID(ctx, tc.tenant)
				if tc.code != "" {
					resources.EXPECT().GetServiceByCode(ctx, tc.code).Return(tc.found, tc.err)
				}
			}

			got, err := NewServiceDirectoryServer(resources).ResolveService(ctx, &servicev1.ResolveServiceRequest{Code: tc.code})
			require.Equal(t, tc.want, status.Code(err))
			if tc.want == codes.OK {
				require.Equal(t, tc.found.ID, got.GetId())
			}
		})
	}
}
