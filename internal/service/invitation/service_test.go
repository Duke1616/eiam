package invitation

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	permissionmocks "github.com/Duke1616/eiam/internal/service/permission/mocks"
	"github.com/Duke1616/eiam/internal/service/user"
	permcontract "github.com/Duke1616/eiam/pkg/contract/permission"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type fakeInvitationRepo struct {
	repository.IInvitationRepository
	createdInv     domain.Invitation
	inv            domain.Invitation
	joinReq        domain.JoinRequest
	usedIncrCalled int
	usedDecrCalled int
	approvedCalled bool
}

func (f *fakeInvitationRepo) Create(ctx context.Context, inv domain.Invitation) error {
	f.createdInv = inv
	return nil
}

func (f *fakeInvitationRepo) GetByCode(ctx context.Context, code string) (domain.Invitation, error) {
	return f.inv, nil
}

func (f *fakeInvitationRepo) IncrUsedCount(ctx context.Context, code string, maxUses int) (int, error) {
	f.usedIncrCalled++
	return 1, nil
}

func (f *fakeInvitationRepo) DecrUsedCount(ctx context.Context, code string) (int, error) {
	f.usedDecrCalled++
	return 0, nil
}

func (f *fakeInvitationRepo) GetJoinRequestByID(ctx context.Context, id int64) (domain.JoinRequest, error) {
	return f.joinReq, nil
}

func (f *fakeInvitationRepo) UpdateJoinRequestStatus(ctx context.Context, id int64, status domain.JoinRequestStatus) error {
	if status == domain.JoinRequestStatusApproved {
		f.approvedCalled = true
	}
	return nil
}

type fakeTenantRepo struct {
	repository.ITenantRepository
	isMember   bool
	bindCalled bool
}

func (f *fakeTenantRepo) FindById(ctx context.Context, id int64) (domain.Tenant, error) {
	return domain.Tenant{ID: id, Name: "测试租户"}, nil
}

func (f *fakeTenantRepo) GetBind(ctx context.Context, userID int64) (domain.Membership, error) {
	if f.isMember {
		return domain.Membership{UserID: userID}, nil
	}
	return domain.Membership{}, errs.ErrInvitationNotFound
}

func (f *fakeTenantRepo) CreateBind(ctx context.Context, userID int64) error {
	f.bindCalled = true
	return nil
}

type fakeUserService struct {
	user.IUserService
	users map[int64]domain.User
}

func (f *fakeUserService) GetById(ctx context.Context, id int64) (domain.User, error) {
	if u, ok := f.users[id]; ok {
		return u, nil
	}
	return domain.User{}, errs.ErrDatabaseError
}

func TestInvitationService_CreateInvitationRoleGrant(t *testing.T) {
	testCases := []struct {
		name      string
		roleCodes []string
		users     map[int64]domain.User
		mock      func(ctrl *gomock.Controller) *permissionmocks.MockIPermissionService
		wantErr   error
	}{
		{
			name:      "无预设角色邀请直接放行",
			roleCodes: nil,
			mock: func(ctrl *gomock.Controller) *permissionmocks.MockIPermissionService {
				return permissionmocks.NewMockIPermissionService(ctrl)
			},
			wantErr: nil,
		},
		{
			name:      "普通邀请人授予自身已拥有的角色子集放行",
			roleCodes: []string{"member"},
			users:     map[int64]domain.User{10: {ID: 10, Username: "alice"}},
			mock: func(ctrl *gomock.Controller) *permissionmocks.MockIPermissionService {
				pSvc := permissionmocks.NewMockIPermissionService(ctrl)
				pSvc.EXPECT().GetAuthorizedCodes(gomock.Any(), "alice").Return([]string{"iam:invitation:add"}, nil)
				pSvc.EXPECT().GetRolesForUser(gomock.Any(), "alice").Return([]string{"member", "viewer"}, nil)
				return pSvc
			},
			wantErr: nil,
		},
		{
			name:      "普通邀请人越权授予 tenant_admin 被拒绝",
			roleCodes: []string{"tenant_admin"},
			users:     map[int64]domain.User{10: {ID: 10, Username: "alice"}},
			mock: func(ctrl *gomock.Controller) *permissionmocks.MockIPermissionService {
				pSvc := permissionmocks.NewMockIPermissionService(ctrl)
				pSvc.EXPECT().GetAuthorizedCodes(gomock.Any(), "alice").Return([]string{"iam:invitation:add"}, nil)
				pSvc.EXPECT().GetRolesForUser(gomock.Any(), "alice").Return([]string{"member"}, nil)
				return pSvc
			},
			wantErr: errs.ErrInvitationRoleGrantExceeded,
		},
		{
			name:      "具备批量分配角色权限的管理员可授予租户角色",
			roleCodes: []string{"developer", "auditor"},
			users:     map[int64]domain.User{10: {ID: 10, Username: "admin"}},
			mock: func(ctrl *gomock.Controller) *permissionmocks.MockIPermissionService {
				pSvc := permissionmocks.NewMockIPermissionService(ctrl)
				pSvc.EXPECT().GetAuthorizedCodes(gomock.Any(), "admin").Return([]string{"iam:invitation:add", permcontract.Role.BatchAssign}, nil)
				return pSvc
			},
			wantErr: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			pSvc := tc.mock(ctrl)
			invRepo := &fakeInvitationRepo{}
			svc := NewInvitationService(invRepo, &fakeTenantRepo{}, pSvc, &fakeUserService{users: tc.users})

			ctx := ctxutil.WithTenantID(context.Background(), 2)
			code, err := svc.CreateInvitation(ctx, 10, 5, 0, tc.roleCodes, false)
			if tc.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tc.wantErr)
				assert.Empty(t, code)
				assert.Empty(t, invRepo.createdInv.Code)
			} else {
				require.NoError(t, err)
				assert.NotEmpty(t, code)
				assert.Equal(t, tc.roleCodes, invRepo.createdInv.RoleCodes)
			}
		})
	}
}

func TestInvitationService_AcceptAndApprovePrivilegeCheck(t *testing.T) {
	t.Run("接受免审邀请时若邀请人已被降权，拒绝授予并回滚名额", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		pSvc := permissionmocks.NewMockIPermissionService(ctrl)
		invRepo := &fakeInvitationRepo{
			inv: domain.Invitation{
				Code:            "inv-1",
				TenantID:        2,
				InviterID:       10,
				RoleCodes:       []string{"tenant_admin"},
				MaxUses:         5,
				RequireApproval: false,
				Status:          domain.InvitationStatusPending,
			},
		}
		tRepo := &fakeTenantRepo{}
		uSvc := &fakeUserService{users: map[int64]domain.User{10: {ID: 10, Username: "demoted_alice"}}}

		pSvc.EXPECT().GetAuthorizedCodes(gomock.Any(), "demoted_alice").Return([]string{"iam:invitation:add"}, nil)
		pSvc.EXPECT().GetRolesForUser(gomock.Any(), "demoted_alice").Return([]string{"member"}, nil)

		svc := NewInvitationService(invRepo, tRepo, pSvc, uSvc)
		_, _, err := svc.AcceptInvitation(context.Background(), "inv-1", 99, "attacker")
		require.ErrorIs(t, err, errs.ErrInvitationRoleGrantExceeded)
		assert.Equal(t, 1, invRepo.usedIncrCalled)
		assert.Equal(t, 1, invRepo.usedDecrCalled)
		assert.False(t, tRepo.bindCalled)
	})

	t.Run("审批入驻申请时若审批人越权授予角色则拦截", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		pSvc := permissionmocks.NewMockIPermissionService(ctrl)
		invRepo := &fakeInvitationRepo{
			joinReq: domain.JoinRequest{
				ID:        100,
				TenantID:  2,
				UserID:    99,
				RoleCodes: []string{"tenant_admin"},
				Status:    domain.JoinRequestStatusPending,
			},
		}
		tRepo := &fakeTenantRepo{}
		uSvc := &fakeUserService{users: map[int64]domain.User{20: {ID: 20, Username: "approver"}}}

		pSvc.EXPECT().GetAuthorizedCodes(gomock.Any(), "approver").Return([]string{"iam:invitation:handle_request"}, nil)
		pSvc.EXPECT().GetRolesForUser(gomock.Any(), "approver").Return([]string{"member"}, nil)

		svc := NewInvitationService(invRepo, tRepo, pSvc, uSvc)
		ctx := ctxutil.WithUserAndTenant(context.Background(), 20, 2)
		err := svc.HandleJoinRequest(ctx, 100, true)
		require.ErrorIs(t, err, errs.ErrInvitationRoleGrantExceeded)
		assert.False(t, tRepo.bindCalled)
		assert.False(t, invRepo.approvedCalled)
	})
}
