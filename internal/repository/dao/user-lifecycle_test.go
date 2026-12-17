package dao

import (
	"context"
	"errors"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestBatchUpsertUsersPreservesLocalStatus(t *testing.T) {
	testCases := []struct {
		name   string
		status domain.Status
	}{
		{name: "保留已停用状态", status: domain.StatusDisable},
		{name: "保留删除中状态", status: domain.StatusDeleting},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			require.NoError(t, err)
			require.NoError(t, db.AutoMigrate(&User{}))
			dao := NewUserDAO(db)
			ctx := context.Background()
			id, err := dao.Create(ctx, User{Username: "alice", Status: int(tc.status)})
			require.NoError(t, err)

			require.NoError(t, dao.BatchUpsertUsers(ctx, []User{
				{Username: "alice", Status: int(domain.StatusActive), Email: "alice@example.com"},
			}))
			user, err := dao.FindById(ctx, id)
			require.NoError(t, err)
			require.Equal(t, int(tc.status), user.Status)
			require.Equal(t, "alice@example.com", user.Email)
		})
	}
}

func TestWithDeletingUserRollsBackFailedSQLCleanup(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&User{}, &UserGroup{}, &UserIdentity{}, &UserProfile{}, &PolicyAssignment{}))
	dao := NewUserDAO(db)
	groupDAO := NewGroupDAO(db)
	policyDAO := NewPolicyDAO(db)
	ctx := context.Background()
	id, err := dao.Create(ctx, User{Username: "alice", Status: int(domain.StatusDisable)})
	require.NoError(t, err)
	require.NoError(t, db.Create(&UserGroup{TenantId: 2, UserId: id, GroupId: 3}).Error)
	require.NoError(t, db.Create(&PolicyAssignment{TenantId: 2, SubType: domain.SubjectTypeUser, SubCode: "alice", PolicyCode: "read"}).Error)
	changed, err := dao.CompareAndSetStatus(ctx, id, 0, int(domain.StatusDisable), int(domain.StatusDeleting))
	require.NoError(t, err)
	require.True(t, changed)

	cleanup := func(txCtx context.Context) {
		require.NoError(t, groupDAO.DeleteMembersByUser(txCtx, id))
		require.NoError(t, dao.Purge(txCtx, id))
		require.NoError(t, policyDAO.DeleteAssignmentsBySubject(txCtx, domain.SubjectTypeUser, "alice"))
	}
	cleanupErr := errors.New("后续清理失败")
	err = dao.WithDeletingUser(ctx, id, func(txCtx context.Context) error {
		cleanup(txCtx)
		return cleanupErr
	})
	require.ErrorIs(t, err, cleanupErr)
	var count int64
	require.NoError(t, db.Model(&UserGroup{}).Where("user_id = ?", id).Count(&count).Error)
	require.EqualValues(t, 1, count)
	require.NoError(t, db.Model(&PolicyAssignment{}).Where("sub_code = ?", "alice").Count(&count).Error)
	require.EqualValues(t, 1, count)
	u, err := dao.FindCredentialState(ctx, id)
	require.NoError(t, err)
	require.Equal(t, int(domain.StatusDeleting), u.Status)
	require.EqualValues(t, 1, u.Version)

	require.NoError(t, dao.WithDeletingUser(ctx, id, func(txCtx context.Context) error {
		cleanup(txCtx)
		return nil
	}))
	_, err = dao.FindCredentialState(ctx, id)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	require.NoError(t, db.Model(&PolicyAssignment{}).Where("sub_code = ?", "alice").Count(&count).Error)
	require.Zero(t, count)
}

func TestAccountUpdatesRejectStaleVersion(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&User{}))
	dao := NewUserDAO(db)
	ctx := context.Background()
	id, err := dao.Create(ctx, User{Username: "alice", Status: int(domain.StatusActive), Password: "old-hash"})
	require.NoError(t, err)

	changed, err := dao.CompareAndSetPassword(ctx, id, 0, "old-hash", "new-hash")
	require.NoError(t, err)
	require.True(t, changed)
	changed, err = dao.CompareAndSetStatus(ctx, id, 0, int(domain.StatusActive), int(domain.StatusDisable))
	require.NoError(t, err)
	require.False(t, changed)
	changed, err = dao.CompareAndSetPassword(ctx, id, 0, "old-hash", "stale-hash")
	require.NoError(t, err)
	require.False(t, changed)

	user, err := dao.FindById(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "new-hash", user.Password)
	require.EqualValues(t, 1, user.Version)
	require.Equal(t, int(domain.StatusActive), user.Status)
}

func TestDeleteBindsArchivesOnlyOwnedPersonalTenant(t *testing.T) {
	testCases := []struct {
		name string
		code string
	}{
		{"现有个人空间", "alice-personal"},
		{"按用户 ID 标识的个人空间", domain.PersonalTenantCode(7)},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			require.NoError(t, err)
			require.NoError(t, db.AutoMigrate(&User{}, &Tenant{}, &Membership{}, &TenantKey{}))
			require.NoError(t, db.Create(&User{ID: 7, Username: "alice"}).Error)
			require.NoError(t, db.Create(&[]Tenant{
				{ID: 2, Code: tc.code, Status: 1},
				{ID: 3, Code: "shared", Status: 1},
			}).Error)
			require.NoError(t, db.Create(&[]Membership{{TenantID: 2, UserID: 7}, {TenantID: 3, UserID: 7}}).Error)
			require.NoError(t, db.Create(&[]TenantKey{
				{TenantID: 2, AccessKey: "personal", Status: 1},
				{TenantID: 3, AccessKey: "shared", Status: 1},
			}).Error)

			ctx := context.Background()
			require.NoError(t, NewTenantDAO(db).DeleteBindsByUser(ctx, 7))
			var tenant Tenant
			require.NoError(t, db.First(&tenant, 2).Error)
			require.EqualValues(t, domain.StatusDisable, tenant.Status)
			var key TenantKey
			require.NoError(t, db.Where("access_key = ?", "personal").First(&key).Error)
			require.EqualValues(t, domain.StatusDisable, key.Status)
			keys := NewTenantKeyDAO(db)
			_, err = keys.FindByAccessKey(ctx, "personal")
			require.ErrorIs(t, err, gorm.ErrRecordNotFound)
			_, err = keys.FindByAccessKey(ctx, "shared")
			require.NoError(t, err)
			require.NotEqual(t, tc.code, domain.PersonalTenantCode(8))
		})
	}
}

func TestWithActiveUsersRejectsDeletedOrDisabledAccounts(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&User{}))
	dao := NewUserDAO(db)
	ctx := context.Background()
	_, err = dao.Create(ctx, User{Username: "disabled", Status: int(domain.StatusDeleting)})
	require.NoError(t, err)
	testCases := []struct {
		username string
		want     error
	}{
		{"disabled", errs.ErrUserDisabled},
		{"missing", errs.ErrInvalidUser},
	}
	for _, tc := range testCases {
		t.Run(tc.username, func(t *testing.T) {
			err := dao.WithActiveUsers(ctx, []string{tc.username}, func(context.Context) error {
				t.Fatal("账号不可授权时不应执行写入")
				return nil
			})
			require.ErrorIs(t, err, tc.want)
		})
	}
}
