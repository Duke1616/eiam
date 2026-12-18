package permission

import (
	"context"
	"testing"

	"github.com/Duke1616/eiam/internal/authz"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/Duke1616/eiam/internal/service/policy"
	rolemocks "github.com/Duke1616/eiam/internal/service/role/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestMergePolicies_ExplicitDeny(t *testing.T) {
	engine, err := authz.NewOPAAuthorizer(t.Context())
	require.NoError(t, err)

	ticketPolicy := func(code string, effect domain.Effect) domain.Policy {
		return domain.Policy{
			Code: code,
			Statement: []domain.Statement{{
				Effect:   effect,
				Action:   []string{"ticket:view"},
				Resource: []string{"*"},
			}},
		}
	}
	managed := ticketPolicy("shared", domain.Allow)
	managed.ID = 12
	attached := map[string][]domain.Policy{
		"user:alice":  {managed},
		"role:reader": {managed},
	}
	allow := ticketPolicy("shared", domain.Allow)
	deny := ticketPolicy("shared", domain.Deny)
	unnamedAllow := ticketPolicy("", domain.Allow)
	unnamedDeny := ticketPolicy("", domain.Deny)

	testCases := []struct {
		name        string
		inline      []domain.Policy
		wantAllowed bool
	}{
		{
			name:        "用户与角色重复挂载同一托管策略只计算一次",
			wantAllowed: true,
		},
		{
			name:   "内联拒绝与托管允许同名",
			inline: []domain.Policy{deny},
		},
		{
			name:   "同名内联策略先允许后拒绝",
			inline: []domain.Policy{allow, deny},
		},
		{
			name:   "同名内联策略先拒绝后允许",
			inline: []domain.Policy{deny, allow},
		},
		{
			name:   "空编码内联策略先允许后拒绝",
			inline: []domain.Policy{unnamedAllow, unnamedDeny},
		},
		{
			name:   "空编码内联策略先拒绝后允许",
			inline: []domain.Policy{unnamedDeny, unnamedAllow},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			roles := make([]domain.Role, len(tc.inline))
			for i, p := range tc.inline {
				roles[i].InlinePolicies = []domain.Policy{p}
			}

			policies := mergePolicies(attached, roles)
			require.ElementsMatch(t, append([]domain.Policy{managed}, tc.inline...), policies)

			allowed, err := engine.Authorize(t.Context(), authz.AuthInput{
				Actions:  []string{"ticket:view"},
				Resource: "urn:iam:api:ticket:GET:/ticket",
				Policies: policies,
			})
			require.NoError(t, err)
			require.Equal(t, tc.wantAllowed, allowed)
		})
	}
}

func TestMergePolicies_ManagedIdentity(t *testing.T) {
	base := domain.Policy{TenantID: 42, ID: 7, Code: "reader"}
	otherTenant := domain.Policy{TenantID: 43, ID: 7, Code: "reader"}
	otherID := domain.Policy{TenantID: 42, ID: 8, Code: "reader"}
	unsaved := domain.Policy{TenantID: 42, Code: "reader"}

	testCases := []struct {
		name  string
		other domain.Policy
		want  []domain.Policy
	}{
		{
			name:  "不同租户使用相同策略编号",
			other: otherTenant,
			want:  []domain.Policy{base, otherTenant},
		},
		{
			name:  "同租户不同编号使用相同策略编码",
			other: otherID,
			want:  []domain.Policy{base, otherID},
		},
		{
			name:  "缺少持久化编号时保留每份策略",
			other: unsaved,
			want:  []domain.Policy{base, unsaved, unsaved},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := mergePolicies(map[string][]domain.Policy{
				"user:alice":  {base, tc.other},
				"role:reader": {base, tc.other},
			}, nil)

			require.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestPermissionService_AssignRolesToUser_RejectInvalidBatch(t *testing.T) {
	testCases := []struct {
		name     string
		username string
		codes    []string
		mock     func(*rolemocks.MockIRoleService)
		wantErr  error
	}{
		{
			name:    "空账号直接拒绝",
			codes:   []string{"reader"},
			wantErr: errs.ErrInvalidUser,
		},
		{
			name:     "空角色编码直接拒绝",
			username: "alice",
			codes:    []string{"reader", ""},
			wantErr:  errs.ErrRoleNotFound,
		},
		{
			name:     "去重后仍有角色缺失时整批拒绝",
			username: "alice",
			codes:    []string{"reader", "reader", "missing"},
			mock: func(roles *rolemocks.MockIRoleService) {
				roles.EXPECT().
					ListByIncludeCodes(gomock.Any(), []string{"reader", "missing"}).
					Return([]domain.Role{{Code: "reader"}}, nil)
			},
			wantErr: errs.ErrRoleNotFound,
		},
		{
			name:     "查询超时保留原始错误",
			username: "alice",
			codes:    []string{"reader"},
			mock: func(roles *rolemocks.MockIRoleService) {
				roles.EXPECT().
					ListByIncludeCodes(gomock.Any(), []string{"reader"}).
					Return(nil, context.DeadlineExceeded)
			},
			wantErr: context.DeadlineExceeded,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			roles := rolemocks.NewMockIRoleService(gomock.NewController(t))
			if tc.mock != nil {
				tc.mock(roles)
			}
			svc := permissionService{roleSvc: roles}
			ctx := ctxutil.WithTenantID(t.Context(), 42)

			ok, err := svc.AssignRolesToUser(ctx, []string{tc.username}, tc.codes)

			require.ErrorIs(t, err, tc.wantErr)
			require.False(t, ok)
		})
	}
}

type policyPageStub struct {
	policy.IPolicyService
	rows []domain.SubjectPolicyAssignment
}

func (p policyPageStub) ListAssignments(_ context.Context, offset, limit int64, _ string, _ string, _ uint8) ([]domain.SubjectPolicyAssignment, int64, error) {
	total := int64(len(p.rows))
	return p.rows[min(offset, total):min(offset+limit, total)], total, nil
}

func (p policyPageStub) ListByCodes(_ context.Context, codes []string) ([]domain.Policy, error) {
	policies := make([]domain.Policy, len(codes))
	for i, code := range codes {
		policies[i] = domain.Policy{Code: code, Name: code}
	}
	return policies, nil
}

func TestPermissionService_ListAuthorizations_PageAcrossTypes(t *testing.T) {
	roles := []domain.RoleBinding{
		{ID: 1, SubjectURN: "user:alice", TargetURN: "role:reader"},
		{ID: 2, SubjectURN: "user:alice", TargetURN: "role:editor"},
		{ID: 3, SubjectURN: "user:alice", TargetURN: "role:owner"},
	}
	policies := policyPageStub{rows: []domain.SubjectPolicyAssignment{
		{ID: 4, SubType: "user", SubCode: "alice", PolicyCode: "view"},
		{ID: 5, SubType: "user", SubCode: "alice", PolicyCode: "edit"},
		{ID: 6, SubType: "user", SubCode: "alice", PolicyCode: "delete"},
	}}
	testCases := []struct {
		name        string
		offset      int64
		wantTargets []string
	}{
		{name: "角色占满整页仍统计策略总数", offset: 0, wantTargets: []string{"reader", "editor"}},
		{name: "跨类型时策略只填剩余位置", offset: 2, wantTargets: []string{"owner", "view"}},
		{name: "恰好跳过全部角色", offset: 3, wantTargets: []string{"view", "edit"}},
		{name: "进入策略页后扣除角色偏移", offset: 4, wantTargets: []string{"edit", "delete"}},
		{name: "末页只有一条策略", offset: 5, wantTargets: []string{"delete"}},
		{name: "超过最后一页仍返回总数", offset: 8},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			const limit int64 = 2
			ctx := ctxutil.WithTenantID(t.Context(), 42)
			repo := repomocks.NewMockIPermissionRepository(gomock.NewController(t))
			totalRoles := int64(len(roles))
			page := roles[min(tc.offset, totalRoles):min(tc.offset+limit, totalRoles)]
			repo.EXPECT().
				ListRoleBindings(ctx, int64(42), tc.offset, limit, "", domain.PrefixRole, "").
				Return(page, totalRoles, nil)
			svc := permissionService{permRepo: repo, policySvc: policies}

			rows, total, err := svc.ListAuthorizations(ctx, domain.AuthorizationQuery{
				Offset: tc.offset,
				Limit:  limit,
			})

			require.NoError(t, err)
			require.Equal(t, int64(6), total)
			var targets []string
			for _, row := range rows {
				targets = append(targets, row.Target.ID)
			}
			require.Equal(t, tc.wantTargets, targets)
		})
	}
}

func TestReachesRole(t *testing.T) {
	parents := map[string][]string{
		"editor":   {"writer", "reader"},
		"writer":   {"reviewer"},
		"reviewer": {"writer"},
		"reader":   {"guest"},
	}
	testCases := []struct {
		name   string
		start  string
		target string
		want   bool
	}{
		{name: "直接继承", start: "editor", target: "reader", want: true},
		{name: "跨层继承", start: "editor", target: "guest", want: true},
		{name: "已有环不影响其他分支", start: "editor", target: "reviewer", want: true},
		{name: "环内无法到达外部角色", start: "writer", target: "guest"},
		{name: "叶子角色没有父级", start: "guest", target: "reader"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, reachesRole(parents, tc.start, tc.target))
		})
	}
}
