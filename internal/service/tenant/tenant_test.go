package tenant

import (
	"context"
	"errors"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	repomocks "github.com/Duke1616/eiam/internal/repository/mocks"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"gorm.io/gorm"
)

const (
	guardTID = int64(7)
	guardUID = int64(100)
)

// tidPinned 校验仓储收到的上下文租户已被显式 tid 覆写，防止查询落到调用方的会话空间上
func tidPinned(want int64) gomock.Matcher {
	return gomock.Cond(func(ctx context.Context) bool {
		return ctxutil.GetTenantID(ctx).Int64() == want
	})
}

// TestTenantService_MembershipContract 成员判定是跨租户边界的唯一真源，
// 在册/不在册/判不了三态必须可分辨：把依赖故障压成「非成员」会让可用性故障伪装成越权拒绝。
func TestTenantService_MembershipContract(t *testing.T) {
	errInfra := errors.New("membership 查询连接超时")

	testCases := []struct {
		name       string
		repoErr    error
		wantMember bool
		wantIsErr  error
		wantDeny   error
	}{
		{
			name:       "契约在册 - 判定为成员并放行",
			wantMember: true,
		},
		{
			name:     "契约缺失 - 判定为非成员并拒绝",
			repoErr:  gorm.ErrRecordNotFound,
			wantDeny: errs.ErrTenantAccessDenied,
		},
		{
			name:      "依赖故障 - 不得降级为非成员放行",
			repoErr:   errInfra,
			wantIsErr: errInfra,
			wantDeny:  errInfra,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			repo := repomocks.NewMockITenantRepository(ctrl)
			// IsMember 与 EnsureMember 各读一次契约，均须带显式目标租户上下文
			repo.EXPECT().GetBind(tidPinned(guardTID), guardUID).
				Return(domain.Membership{}, tc.repoErr).Times(2)

			svc := &tenantService{repo: repo}
			ctx := ctxutil.WithTenantID(context.Background(), ctxutil.SystemTenantID)

			member, errIs := svc.IsMember(ctx, guardTID, guardUID)
			assert.ErrorIs(t, errIs, tc.wantIsErr)
			assert.Equal(t, tc.wantMember, member)
			assert.ErrorIs(t, svc.EnsureMember(ctx, guardTID, guardUID), tc.wantDeny)
		})
	}
}

// TestTenantService_MembersOf 批量展示态必须按目标空间精确取数，
// 且空入参不得打到仓储（防 IN () 空条件报错）。
func TestTenantService_MembersOf(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	repo := repomocks.NewMockITenantRepository(ctrl)
	repo.EXPECT().ListBindsByUsersAndTenant(tidPinned(guardTID), []int64{guardUID, 101}).
		Return([]domain.Membership{{UserID: guardUID, TenantID: guardTID}}, nil)

	svc := &tenantService{repo: repo}
	members, err := svc.MembersOf(context.Background(), guardTID, []int64{guardUID, 101})
	assert.NoError(t, err)
	assert.Equal(t, map[int64]bool{guardUID: true}, members)

	empty, err := svc.MembersOf(context.Background(), guardTID, nil)
	assert.NoError(t, err)
	assert.Empty(t, empty)
}
