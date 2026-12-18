package integration

import (
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"testing"
)

// 租户创建和授权都会在事务中锁定真实账号，测试必须先建立有效主体。
func seedActiveUser(t *testing.T, db *gorm.DB, id int64, name string) {
	t.Helper()
	user := dao.User{ID: id, Username: name, Status: int(domain.StatusActive)}
	require.NoError(t, db.Create(&user).Error)
	t.Cleanup(func() {
		require.NoError(t, db.Where("id = ? AND username = ?", user.ID, name).Delete(&dao.User{}).Error)
	})
}
