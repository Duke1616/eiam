package dao

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/gormx"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestServiceDeleteByCodeTransaction(t *testing.T) {
	rollback := errors.New("回滚事务")
	testCases := []struct {
		name      string
		deleteTid int64
		txErr     error
		deleted   bool
	}{
		{name: "当前租户提交删除", deleteTid: 10, deleted: true},
		{name: "当前租户回滚删除", deleteTid: 10, txErr: rollback},
		{name: "系统租户无法删除其他租户的服务", deleteTid: ctxutil.SystemTenantID},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			sqlDB.SetMaxOpenConns(1)
			t.Cleanup(func() { _ = sqlDB.Close() })
			require.NoError(t, db.Use(gormx.NewTenantPlugin()))
			require.NoError(t, db.AutoMigrate(&Service{}))

			ownerCtx := ctxutil.WithTenantID(context.Background(), 10)
			serviceDAO := NewServiceDAO(db)
			_, err = serviceDAO.Create(ownerCtx, Service{Code: "external", Name: "外部服务", Category: "external"})
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(ownerCtx, time.Second)
			defer cancel()
			err = NewPermissionDAO(db).Transaction(ctx, func(txCtx context.Context) error {
				if err := serviceDAO.DeleteByCode(ctxutil.WithTenantID(txCtx, tc.deleteTid), "external"); err != nil {
					return err
				}
				return tc.txErr
			})
			require.ErrorIs(t, err, tc.txErr)

			_, err = serviceDAO.GetByCode(ownerCtx, "external")
			if tc.deleted {
				require.ErrorIs(t, err, gorm.ErrRecordNotFound)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
