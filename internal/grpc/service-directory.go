package grpc

import (
	"context"
	"errors"
	"strings"

	servicev1 "github.com/Duke1616/eiam/api/proto/gen/eiam/service/v1"
	"github.com/Duke1616/eiam/internal/service/resource"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

type serviceDirectoryServer struct {
	servicev1.UnimplementedServiceDirectoryServer
	resources resource.IResourceService
}

func NewServiceDirectoryServer(resources resource.IResourceService) servicev1.ServiceDirectoryServer {
	return &serviceDirectoryServer{resources: resources}
}

func (s *serviceDirectoryServer) ResolveService(ctx context.Context, req *servicev1.ResolveServiceRequest) (*servicev1.ResolveServiceResponse, error) {
	tenantID := ctxutil.GetTenantID(ctx).Int64()
	if tenantID <= 0 {
		return nil, status.Error(codes.Unauthenticated, "查询服务目录需要租户上下文")
	}
	code := strings.TrimSpace(req.GetCode())
	if code == "" {
		return nil, status.Error(codes.InvalidArgument, "服务码不能为空")
	}

	service, err := s.resources.GetServiceByCode(ctx, code)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, status.Error(codes.NotFound, "服务未在 EIAM 注册")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, "查询 EIAM 服务目录失败")
	}
	// 平台服务可供各租户集成，外部注册服务仍由归属租户隔离。
	if !service.IsPlatform() && service.TenantID != tenantID {
		return nil, status.Error(codes.NotFound, "服务未在当前租户注册")
	}
	return &servicev1.ResolveServiceResponse{Id: service.ID}, nil
}
