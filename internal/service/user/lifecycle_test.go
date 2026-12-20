package user

import (
	"context"
	"errors"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	permissionmocks "github.com/Duke1616/eiam/internal/service/permission/mocks"
	"github.com/Duke1616/eiam/internal/service/user/linkage"
	linkagemocks "github.com/Duke1616/eiam/internal/service/user/linkage/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/sessionx"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
)

type stubTracker struct {
	revokedAll []int64
}

func (s *stubTracker) Track(context.Context, int64, string) error          { return nil }
func (s *stubTracker) Revoke(context.Context, int64, string) error         { return nil }
func (s *stubTracker) Extend(context.Context, int64, string) (bool, error) { return true, nil }

func (s *stubTracker) Alive(context.Context, int64, string) (bool, error) {
	return true, nil
}

func (s *stubTracker) RevokeAll(_ context.Context, uid int64) error {
	s.revokedAll = append(s.revokedAll, uid)
	return nil
}

func useTracker(t *testing.T) *stubTracker {
	t.Helper()

	tracker := &stubTracker{}
	prev := sessionx.DefaultTracker()
	sessionx.SetDefaultTracker(tracker)
	t.Cleanup(func() { sessionx.SetDefaultTracker(prev) })

	return tracker
}

type lifecycleDeps struct {
	repo       *repomocks.MockIUserRepository
	groupRepo  *repomocks.MockIGroupRepository
	deptRepo   *repomocks.MockIDepartmentRepository
	tenantRepo *repomocks.MockITenantRepository
	tokenRepo  *repomocks.MockIPersonalTokenRepository
	permSvc    *permissionmocks.MockIPermissionService
	svc        ILifecycleService
}

func newLifecycleDeps(ctrl *gomock.Controller, providers ...linkage.IProvider) lifecycleDeps {
	deps := lifecycleDeps{
		repo:       repomocks.NewMockIUserRepository(ctrl),
		groupRepo:  repomocks.NewMockIGroupRepository(ctrl),
		deptRepo:   repomocks.NewMockIDepartmentRepository(ctrl),
		tenantRepo: repomocks.NewMockITenantRepository(ctrl),
		tokenRepo:  repomocks.NewMockIPersonalTokenRepository(ctrl),
		permSvc:    permissionmocks.NewMockIPermissionService(ctrl),
	}

	deps.svc = NewLifecycleService(
		deps.repo, deps.groupRepo, deps.deptRepo, deps.tenantRepo, deps.tokenRepo,
		deps.permSvc, linkage.NewRegistry(providers...),
	)

	return deps
}

var ldapIdentity = domain.UserIdentity{Provider: "ldap", LdapInfo: domain.LdapInfo{DN: "uid=alice,dc=example"}}

func TestLifecycleService_Disable(t *testing.T) {
	testCases := []struct {
		name        string
		providers   []string
		mockSetup   func(deps lifecycleDeps, ldap *linkagemocks.MockIProvider)
		wantResults []linkage.Result
		wantErr     error
	}{
		{
			name:      "停用并联动勾选的身份源",
			providers: []string{"ldap"},
			mockSetup: func(deps lifecycleDeps, ldap *linkagemocks.MockIProvider) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusActive, Identities: []domain.UserIdentity{ldapIdentity}}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusActive, domain.StatusDisable).Return(true, nil)
				ldap.EXPECT().Disable(gomock.Any(), ldapIdentity).Return(nil)
			},
			wantResults: []linkage.Result{{Provider: "ldap", Identity: "uid=alice,dc=example", Success: true}},
		},
		{
			name:      "未勾选时仅做本地停用",
			providers: nil,
			mockSetup: func(deps lifecycleDeps, _ *linkagemocks.MockIProvider) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusActive, Identities: []domain.UserIdentity{ldapIdentity}}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusActive, domain.StatusDisable).Return(true, nil)
			},
			wantResults: []linkage.Result{},
		},
		{
			name:      "本地状态更新失败即中止，不触碰外部身份源",
			providers: []string{"ldap"},
			mockSetup: func(deps lifecycleDeps, _ *linkagemocks.MockIProvider) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusActive, Identities: []domain.UserIdentity{ldapIdentity}}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusActive, domain.StatusDisable).Return(false, errors.New("db error"))
			},
			wantResults: nil,
			wantErr:     errors.New("停用账号失败"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			tracker := useTracker(t)
			ldap := linkagemocks.NewMockIProvider(ctrl)
			ldap.EXPECT().Name().Return("ldap").AnyTimes()

			deps := newLifecycleDeps(ctrl, ldap)
			tc.mockSetup(deps, ldap)

			results, err := deps.svc.Disable(ctxutil.WithUserAndTenant(context.Background(), 99, ctxutil.SystemTenantID), 1, tc.providers)
			if tc.wantErr != nil {
				assert.ErrorContains(t, err, tc.wantErr.Error())
				assert.Nil(t, results)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.wantResults, results)
			}

			assert.Empty(t, tracker.revokedAll)
		})
	}
}

func TestLifecycleService_Enable(t *testing.T) {
	testCases := []struct {
		name      string
		mockSetup func(deps lifecycleDeps)
		wantErr   error
	}{
		{
			name: "恢复账号本地状态",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusDisable}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusDisable, domain.StatusActive).Return(true, nil)
			},
		},
		{
			name: "清理中的账号不能启用",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Status: domain.StatusDeleting}, nil)
			},
			wantErr: errs.ErrUserStateChanged,
		},
		{
			name: "更新失败时回传错误",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusDisable}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusDisable, domain.StatusActive).Return(false, errors.New("db error"))
			},
			wantErr: errors.New("启用账号失败"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			deps := newLifecycleDeps(ctrl)
			tc.mockSetup(deps)

			err := deps.svc.Enable(ctxutil.WithUserAndTenant(context.Background(), 99, ctxutil.SystemTenantID), 1)
			if tc.wantErr != nil {
				assert.ErrorContains(t, err, tc.wantErr.Error())
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestLifecycleService_Delete(t *testing.T) {
	testCases := []struct {
		name        string
		mockSetup   func(deps lifecycleDeps)
		wantErr     error
		wantRevoked bool
	}{
		{
			name: "未停用账号拒绝删除",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusActive}, nil)
			},
			wantErr: errs.ErrUserNotDisabled,
		},
		{
			name: "已停用账号先执行同库清理再撤授权",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusDisable}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusDisable, domain.StatusDeleting).Return(true, nil)
				deps.repo.EXPECT().WithDeletingUser(gomock.Any(), int64(1), gomock.Any()).
					DoAndReturn(func(ctx context.Context, _ int64, cleanup func(context.Context) error) error {
						return cleanup(ctx)
					})

				gomock.InOrder(
					deps.groupRepo.EXPECT().RemoveUserFromAllGroups(gomock.Any(), int64(1)).Return(nil),
					deps.deptRepo.EXPECT().RemoveUserFromAllDepartments(gomock.Any(), int64(1)).Return(nil),
					deps.tokenRepo.EXPECT().DeleteByUser(gomock.Any(), int64(1)).Return(nil),
					deps.tenantRepo.EXPECT().RemoveUserFromAllTenants(gomock.Any(), int64(1)).Return(nil),
					deps.repo.EXPECT().Purge(gomock.Any(), int64(1)).Return(nil),
					deps.permSvc.EXPECT().RevokeUserAuthorizations(gomock.Any(), "alice").Return(nil),
				)
			},
			wantRevoked: true,
		},
		{
			name: "级联清理中途失败即中止，主体保留可重试",
			mockSetup: func(deps lifecycleDeps) {
				deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).
					Return(domain.User{ID: 1, Username: "alice", Status: domain.StatusDisable}, nil)
				deps.repo.EXPECT().CompareAndSetStatus(gomock.Any(), int64(1), int64(0), domain.StatusDisable, domain.StatusDeleting).Return(true, nil)
				deps.repo.EXPECT().WithDeletingUser(gomock.Any(), int64(1), gomock.Any()).
					DoAndReturn(func(ctx context.Context, _ int64, cleanup func(context.Context) error) error {
						return cleanup(ctx)
					})

				deps.groupRepo.EXPECT().RemoveUserFromAllGroups(gomock.Any(), int64(1)).
					Return(errors.New("db error"))
			},
			wantErr:     errors.New("清除用户组成员关系失败"),
			wantRevoked: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			tracker := useTracker(t)
			deps := newLifecycleDeps(ctrl)
			tc.mockSetup(deps)

			err := deps.svc.Delete(ctxutil.WithUserAndTenant(context.Background(), 99, ctxutil.SystemTenantID), 1)
			if tc.wantErr != nil {
				assert.ErrorContains(t, err, tc.wantErr.Error())
			} else {
				assert.NoError(t, err)
			}

			if tc.wantRevoked {
				assert.Equal(t, []int64{1}, tracker.revokedAll)
			} else {
				assert.Empty(t, tracker.revokedAll)
			}
		})
	}

	t.Run("禁止删除当前登录账号本身", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		deps := newLifecycleDeps(ctrl)
		err := deps.svc.Delete(ctxutil.WithUserAndTenant(context.Background(), 1, ctxutil.SystemTenantID), 1)
		assert.ErrorIs(t, err, errs.ErrUserSelfOperationForbidden)
	})
}

func TestLifecycleService_PreviewLinkage(t *testing.T) {
	passkeyIdentity := domain.UserIdentity{Provider: "passkey", IdentityID: "cred-1"}

	testCases := []struct {
		name         string
		registerLdap bool
		wantLinkable []bool
	}{
		{
			name:         "已注册适配器的身份标记为可联动",
			registerLdap: true,
			wantLinkable: []bool{true, false},
		},
		{
			name:         "未注册适配器时全部不可联动",
			registerLdap: false,
			wantLinkable: []bool{false, false},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			var providers []linkage.IProvider
			if tc.registerLdap {
				ldap := linkagemocks.NewMockIProvider(ctrl)
				ldap.EXPECT().Name().Return("ldap").AnyTimes()
				providers = append(providers, ldap)
			}

			deps := newLifecycleDeps(ctrl, providers...)
			deps.repo.EXPECT().FindById(gomock.Any(), int64(1)).Return(domain.User{
				ID:         1,
				Username:   "alice",
				Identities: []domain.UserIdentity{ldapIdentity, passkeyIdentity},
			}, nil)

			targets, err := deps.svc.PreviewLinkage(ctxutil.WithUserAndTenant(context.Background(), 99, ctxutil.SystemTenantID), 1)
			assert.NoError(t, err)
			assert.Equal(t, []string{"ldap", "passkey"}, lo.Map(targets, func(t linkage.Target, _ int) string {
				return t.Provider
			}))

			for i, linkable := range tc.wantLinkable {
				assert.Equal(t, linkable, targets[i].Linkable)
				if !linkable {
					assert.NotEmpty(t, targets[i].Reason)
				}
			}
		})
	}
}

func TestLifecycleServiceRejectsNonSystemOrigin(t *testing.T) {
	testCases := []struct {
		name string
		ctx  context.Context
	}{
		{name: "缺少租户上下文", ctx: context.Background()},
		{name: "普通租户", ctx: ctxutil.WithUserAndTenant(context.Background(), 99, 3)},
		{name: "非系统来源进入系统空间", ctx: ctxutil.WithOriginTenantID(
			ctxutil.WithUserAndTenant(context.Background(), 99, ctxutil.SystemTenantID), 3,
		)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			deps := newLifecycleDeps(gomock.NewController(t))
			_, err := deps.svc.Disable(tc.ctx, 1, nil)
			assert.ErrorIs(t, err, errs.ErrUserLifecycleForbidden)
			assert.ErrorIs(t, deps.svc.Enable(tc.ctx, 1), errs.ErrUserLifecycleForbidden)
			assert.ErrorIs(t, deps.svc.Delete(tc.ctx, 1), errs.ErrUserLifecycleForbidden)
		})
	}
}

func TestBatchDeleteUsers(t *testing.T) {
	testCases := []struct {
		name    string
		origin  int64
		ids     []int64
		wantErr error
	}{
		{"跨租户操作在查询前拒绝", 7, []int64{2}, errs.ErrUserLifecycleForbidden},
		{"空列表", ctxutil.SystemTenantID, nil, nil},
		{"去重后按首次出现顺序返回各自错误", ctxutil.SystemTenantID, []int64{2, 9, 3, 2}, nil},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			deps := newLifecycleDeps(gomock.NewController(t))
			ctx := ctxutil.WithTenantID(t.Context(), ctxutil.SystemTenantID)
			ctx = ctxutil.WithOriginTenantID(ctx, tc.origin)
			ctx = ctxutil.WithUserID(ctx, 9)
			if tc.wantErr == nil && len(tc.ids) > 0 {
				deps.repo.EXPECT().FindById(ctx, int64(2)).Return(domain.User{ID: 2, Status: domain.StatusActive}, nil)
				deps.repo.EXPECT().FindById(ctx, int64(3)).Return(domain.User{}, context.Canceled)
			}
			got, err := deps.svc.BatchDelete(ctx, tc.ids)
			assert.ErrorIs(t, err, tc.wantErr)
			if tc.wantErr != nil || len(tc.ids) == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, []DeleteResult{{UserID: 2, Err: errs.ErrUserNotDisabled}, {UserID: 9, Err: errs.ErrUserSelfOperationForbidden}, {UserID: 3, Err: context.Canceled}}, got)
		})
	}
}
