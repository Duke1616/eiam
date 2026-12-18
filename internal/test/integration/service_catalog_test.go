package integration

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/samber/lo"
	"github.com/stretchr/testify/require"
)

// registerExternalServices 在当前租户上下文登记测试用外部服务。
// 授权入口要求动作所属服务必须落在租户可见的服务目录内，测试里的临时动作码需先登记对应服务。
func registerExternalServices(t *testing.T, svc resource.IResourceService, ctx context.Context, codes ...string) {
	t.Helper()
	for _, code := range codes {
		_, err := svc.RegisterExternalService(ctx, domain.Service{Code: code, Name: code})
		require.NoError(t, err)
	}
}

// registerPlatformServices 登记平台内置服务（对所有租户可见），供测试引用 iam 等平台动作码。
func registerPlatformServices(t *testing.T, svc resource.IResourceService, codes ...string) {
	t.Helper()
	sysCtx := ctxutil.WithTenantID(context.Background(), ctxutil.SystemTenantID)
	services := lo.Map(codes, func(code string, _ int) domain.Service {
		return domain.Service{
			Code:     code,
			Name:     code,
			Category: domain.ServiceCategoryPlatform,
			TenantID: ctxutil.SystemTenantID,
		}
	})
	require.NoError(t, svc.BatchRegisterServices(sysCtx, services))
}
