package dao

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func newBindingDB(t *testing.T, seed ...CasbinRule) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)

	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })

	require.NoError(t, db.AutoMigrate(&CasbinRule{}))
	if len(seed) > 0 {
		rows := slices.Clone(seed)
		require.NoError(t, db.Create(&rows).Error)
	}
	return db
}

func requireBindings(t *testing.T, db *gorm.DB, want []CasbinRule) {
	t.Helper()
	var got []CasbinRule
	require.NoError(t, db.Omit("id").Find(&got).Error)
	require.ElementsMatch(t, want, got)
}

func TestPermissionDAO_InsertRoleBindings(t *testing.T) {
	reader := CasbinRule{Ptype: "g", V0: "user:alice", V1: "role:reader", V2: "42", V3: "100"}
	retry := reader
	retry.V3 = "200"
	otherTenant := reader
	otherTenant.V2 = "43"
	abort := errors.New("模拟外层事务失败")

	testCases := []struct {
		name              string
		batches           [][]CasbinRule
		outerErr          error
		wantRows          []CasbinRule
		wantNotifications int
	}{
		{
			name:              "同批重复和跨批重试均保留首次授权时间",
			batches:           [][]CasbinRule{{reader, reader}, {retry}},
			wantRows:          []CasbinRule{reader},
			wantNotifications: 1,
		},
		{
			name:              "不同租户的同名角色独立保存",
			batches:           [][]CasbinRule{{reader, otherTenant}},
			wantRows:          []CasbinRule{reader, otherTenant},
			wantNotifications: 1,
		},
		{
			name:     "内层成功后外层回滚不发布通知",
			batches:  [][]CasbinRule{{reader}},
			outerErr: abort,
		},
		{
			name:    "空批次不触发刷新",
			batches: [][]CasbinRule{nil},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db := newBindingDB(t)
			dao := NewPermissionDAO(db)
			notifications := 0
			notify := func() { notifications++ }

			err := doTx(t.Context(), db, func(outer context.Context) error {
				for _, batch := range tc.batches {
					err := doTx(outer, db, func(inner context.Context) error {
						return dao.InsertRoleBindings(inner, batch, notify)
					})
					if err != nil {
						return err
					}
				}
				require.Zero(t, notifications, "外层事务尚未提交")
				return tc.outerErr
			})

			require.ErrorIs(t, err, tc.outerErr)
			requireBindings(t, db, tc.wantRows)
			require.Equal(t, tc.wantNotifications, notifications)
		})
	}
}

func TestPermissionDAO_RemoveRoleBindings(t *testing.T) {
	reader := CasbinRule{Ptype: "g", V0: "user:alice", V1: "role:reader", V2: "42"}
	editor := CasbinRule{Ptype: "g", V0: "user:alice", V1: "role:editor", V2: "42"}
	otherTenant := CasbinRule{Ptype: "g", V0: "user:alice", V1: "role:reader", V2: "43"}
	otherUser := CasbinRule{Ptype: "g", V0: "user:bob", V1: "role:reader", V2: "42"}
	group := CasbinRule{Ptype: "g", V0: "group:alice", V1: "role:reader", V2: "42"}
	all := []CasbinRule{reader, editor, otherTenant, otherUser, group}
	abort := errors.New("模拟注销事务回滚")

	testCases := []struct {
		name              string
		remove            func(context.Context, IPermissionDAO, func()) error
		outerErr          error
		wantRows          []CasbinRule
		wantNotifications int
	}{
		{
			name: "撤销仅影响本租户指定用户的指定角色",
			remove: func(ctx context.Context, dao IPermissionDAO, notify func()) error {
				return dao.DeleteRoleBindings(ctx, 42, []string{"user:alice"}, []string{"role:reader"}, notify)
			},
			wantRows:          []CasbinRule{editor, otherTenant, otherUser, group},
			wantNotifications: 1,
		},
		{
			name: "注销清理所有租户的用户关系并保留同名组",
			remove: func(ctx context.Context, dao IPermissionDAO, notify func()) error {
				return dao.PurgeUserBindings(ctx, "user:alice", notify)
			},
			wantRows:          []CasbinRule{otherUser, group},
			wantNotifications: 1,
		},
		{
			name: "注销回滚保留全部关系",
			remove: func(ctx context.Context, dao IPermissionDAO, notify func()) error {
				return dao.PurgeUserBindings(ctx, "user:alice", notify)
			},
			outerErr: abort,
			wantRows: all,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db := newBindingDB(t, all...)
			dao := NewPermissionDAO(db)
			notifications := 0
			notify := func() { notifications++ }

			err := doTx(t.Context(), db, func(ctx context.Context) error {
				if err := tc.remove(ctx, dao, notify); err != nil {
					return err
				}
				require.Zero(t, notifications)
				return tc.outerErr
			})

			require.ErrorIs(t, err, tc.outerErr)
			requireBindings(t, db, tc.wantRows)
			require.Equal(t, tc.wantNotifications, notifications)
		})
	}
}
