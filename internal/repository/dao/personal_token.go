package dao

import (
	"context"
	"time"

	"github.com/Duke1616/eiam/pkg/gormx"
	"gorm.io/gorm"
)

// IPersonalTokenDAO 个人 API Token 持久化接口
type IPersonalTokenDAO interface {
	// Create 在当前租户为指定用户创建令牌，只持久化校验用的摘要。
	Create(ctx context.Context, pt PersonalToken) (int64, error)
	// FindByTokenHash 按摘要定位令牌，供尚未建立租户上下文的鉴权入口使用。
	FindByTokenHash(ctx context.Context, tokenHash string) (PersonalToken, error)
	// ListByUser 列出用户在当前租户拥有的令牌。
	ListByUser(ctx context.Context, userID int64) ([]PersonalToken, error)
	// UpdateStatus 按当前租户和令牌所有者限定状态更新范围。
	UpdateStatus(ctx context.Context, id, userID int64, status uint8) error
	// Delete 按当前租户和令牌所有者删除单个令牌。
	Delete(ctx context.Context, id, userID int64) error
	// DeleteByUser 跨租户清除该用户的全部个人令牌
	DeleteByUser(ctx context.Context, userID int64) error
}

type personalTokenDAO struct {
	db *gorm.DB
}

// NewPersonalTokenDAO 构造个人 API Token DAO
func NewPersonalTokenDAO(db *gorm.DB) IPersonalTokenDAO {
	return &personalTokenDAO{db: db}
}

// PersonalToken 租户内个人访问令牌持久化实体（受 gormx 多租户自动隔离保护）
type PersonalToken struct {
	ID          int64  `gorm:"primaryKey;autoIncrement;comment:'主键ID'"`
	TenantID    int64  `gorm:"index:idx_tenant_user;column:tenant_id;not null;comment:'所属租户ID'"`
	UserID      int64  `gorm:"index:idx_tenant_user;column:user_id;not null;comment:'所属用户ID'"`
	Name        string `gorm:"column:name;type:varchar(128);not null;comment:'令牌名称/用途说明'"`
	TokenPrefix string `gorm:"column:token_prefix;type:varchar(32);not null;comment:'脱敏前缀（用于控制台展示）'"`
	TokenHash   string `gorm:"uniqueIndex;column:token_hash;type:varchar(64);not null;comment:'令牌SHA-256哈希值'"`
	ExpiresAt   int64  `gorm:"column:expires_at;default:0;comment:'过期毫秒时间戳（0表示永不过期）'"`
	Status      uint8  `gorm:"column:status;type:tinyint;default:1;comment:'状态（1:启用 2:禁用）'"`
	Ctime       int64  `gorm:"column:ctime;comment:'创建毫秒时间戳'"`
	Utime       int64  `gorm:"column:utime;comment:'更新毫秒时间戳'"`
}

func (PersonalToken) TableName() string {
	return "personal_token"
}

func (d *personalTokenDAO) Create(ctx context.Context, pt PersonalToken) (int64, error) {
	now := time.Now().UnixMilli()
	pt.Ctime = now
	pt.Utime = now
	err := d.db.WithContext(ctx).Create(&pt).Error
	return pt.ID, err
}

func (d *personalTokenDAO) FindByTokenHash(ctx context.Context, tokenHash string) (PersonalToken, error) {
	// 认证阶段尚未确立租户上下文，显式提权反查 Token 对应的真实租户与主体
	ctx = gormx.IgnoreTenantContext(ctx)
	var pt PersonalToken
	err := transactionDB(ctx, d.db).Where("token_hash = ?", tokenHash).First(&pt).Error
	return pt, err
}

func (d *personalTokenDAO) ListByUser(ctx context.Context, userID int64) ([]PersonalToken, error) {
	var pts []PersonalToken
	err := d.db.WithContext(ctx).
		Where("user_id = ?", userID).
		Order("id DESC").
		Find(&pts).Error
	return pts, err
}

func (d *personalTokenDAO) UpdateStatus(ctx context.Context, id, userID int64, status uint8) error {
	res := d.db.WithContext(ctx).Model(&PersonalToken{}).
		Where("id = ? AND user_id = ?", id, userID).
		Updates(map[string]any{
			"status": status,
			"utime":  time.Now().UnixMilli(),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func (d *personalTokenDAO) Delete(ctx context.Context, id, userID int64) error {
	res := d.db.WithContext(ctx).
		Where("id = ? AND user_id = ?", id, userID).
		// Delete 按当前租户和令牌所有者删除单个令牌。
		Delete(&PersonalToken{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// DeleteByUser 删除账号时使用，必须显式提权跨租户清理，否则残留令牌仍可用于 API 访问
func (d *personalTokenDAO) DeleteByUser(ctx context.Context, userID int64) error {
	ctx = gormx.IgnoreTenantContext(ctx)
	return transactionDB(ctx, d.db).Where("user_id = ?", userID).Delete(&PersonalToken{}).Error
}
