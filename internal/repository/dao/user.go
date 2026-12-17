package dao

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/sqlx"
	"github.com/samber/lo"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// IUserDAO 用户数据持久化接口
type IUserDAO interface {
	// WithActiveUsers 锁定待授权账号，防止写入与账号停用或删除交错。
	WithActiveUsers(ctx context.Context, usernames []string, fn func(context.Context) error) error
	// CompareAndSetPassword 仅在旧哈希与版本匹配时写入新密码，并推进版本以撤销旧凭据。
	// 返回 false 且无错误表示更新条件未命中。
	CompareAndSetPassword(ctx context.Context, id, version int64, oldHash, newHash string) (bool, error)
	// FindCredentialState 仅读取状态与版本，供会话校验使用。
	FindCredentialState(ctx context.Context, id int64) (User, error)
	// WithDeletingUser 锁定删除中的账号，并将同库清理纳入同一事务，避免并发清理同一账号。
	WithDeletingUser(ctx context.Context, id int64, cleanup func(context.Context) error) error
	// CompareAndSetStatus 同时比较原状态和版本，防止账号回到原状态后仍接受过期操作。
	// 返回 false 且无错误表示更新条件未命中。
	CompareAndSetStatus(ctx context.Context, id, version int64, from, to int) (bool, error)
	// Create 新增基础用户记录
	Create(ctx context.Context, u User) (int64, error)
	// Update 事务性更新用户基础资料与名片信息
	Update(ctx context.Context, u User, ui UserProfile) (int64, error)

	// FindById 根据 ID 获取基础用户对象
	FindById(ctx context.Context, id int64) (User, error)
	// FindByIds 批量根据 ID 获取基础用户对象
	FindByIds(ctx context.Context, ids []int64) ([]User, error)
	// FindByUsername 根据用户名获取基础用户对象
	FindByUsername(ctx context.Context, username string) (User, error)
	// FindByUsernames 根据用户名获取基础用户对象
	FindByUsernames(ctx context.Context, usernames []string) ([]User, error)
	// FindByEmail 根据邮箱获取基础用户对象
	FindByEmail(ctx context.Context, email string) (User, error)
	// FindByIdentities 按外部身份标识类型与值列表批量获取基础用户对象
	FindByIdentities(ctx context.Context, identityType string, values []string) ([]User, error)

	// FindProfileByUserId 获取用户业务名片 (Profile)
	FindProfileByUserId(ctx context.Context, userID int64) (UserProfile, error)

	// FindProfilesByUserIds 批量获取用户业务名片
	FindProfilesByUserIds(ctx context.Context, userIDs []int64) ([]UserProfile, error)
	// FindIdentitiesByUserId 获取单个绑定的所有外部身份源信息
	FindIdentitiesByUserId(ctx context.Context, userID int64) ([]UserIdentity, error)
	// FindIdentitiesByUserIds 获取用户绑定的所有外部身份源信息
	FindIdentitiesByUserIds(ctx context.Context, userIDs []int64) ([]UserIdentity, error)
	// SaveProfile 保存或更新名片信息
	SaveProfile(ctx context.Context, ui UserProfile) error
	// SaveIdentity 绑定或更新外部身份源 (Ldap/Feishu 等)
	SaveIdentity(ctx context.Context, ui UserIdentity) error

	// FindIdentityByExternal 根据第三方平台的唯一标识查找关联身份
	FindIdentityByExternal(ctx context.Context, provider, externalID string) (UserIdentity, error)

	// List 分页模糊查询用户列表（支持 tid 隔离与关键字搜索）
	List(ctx context.Context, offset, limit int64, keyword string) ([]User, error)
	// Count 统计用户总数
	Count(ctx context.Context, keyword string) (int64, error)
	// Search 模糊搜索当前租户下的成员用户
	Search(ctx context.Context, keyword string, offset, limit int64) ([]User, error)
	// CountSearch 统计搜索结果总数
	CountSearch(ctx context.Context, keyword string) (int64, error)
	// Purge 彻底清除用户主体及其名片、外部身份绑定
	Purge(ctx context.Context, id int64) error
	// FindUsersByUsernames 批量根据用户名获取用户
	FindUsersByUsernames(ctx context.Context, usernames []string) ([]User, error)
	// GetAttachedUsersWithFilter 联表分页获取关联角色的用户详情，支持关键词过滤
	GetAttachedUsersWithFilter(ctx context.Context, roleCode string, offset, limit int64, keyword string) ([]User, int64, error)
	// BatchUpsertUsers 批量更新/写入基础用户资料
	BatchUpsertUsers(ctx context.Context, users []User) error
	// BatchUpsertProfilesAndIdentities 批量更新/写入名片与身份标记
	BatchUpsertProfilesAndIdentities(ctx context.Context, profiles []UserProfile, identities []UserIdentity) error
	// UpdateLastLoginAt 更新最近登录时间
	UpdateLastLoginAt(ctx context.Context, id int64, loginAt int64) error
	// UpdateLastActiveTenantID 更新用户最近一次活跃租户 ID
	UpdateLastActiveTenantID(ctx context.Context, id int64, tenantID int64) error
	// DeleteIdentity 解除外部身份绑定
	DeleteIdentity(ctx context.Context, userID int64, provider, identityID string) error
	// FindIdentitiesByUserID 根据用户 ID 和提供商查询身份列表
	FindIdentitiesByUserID(ctx context.Context, userID int64, provider string) ([]UserIdentity, error)
	// FindByIdentity 根据身份标识查找关联的完整用户
	FindByIdentity(ctx context.Context, provider, identityID string) (User, UserProfile, []UserIdentity, error)
	// UpdateMfa 更新用户 MFA 绑定信息
	UpdateMfa(ctx context.Context, id int64, mfaType, mfaSecret string) error
}

type userDAO struct {
	db *gorm.DB
}

func NewUserDAO(db *gorm.DB) IUserDAO {
	return &userDAO{db: db}
}

// membershipScope 封装多租户 Membership 隔离逻辑
// 返回一个 GORM Scope 函数，自动注入针对指定租户的成员过滤条件
func (dao *userDAO) membershipScope(tid int64) func(db *gorm.DB) *gorm.DB {
	return func(db *gorm.DB) *gorm.DB {
		subQuery := dao.db.Session(&gorm.Session{}).Model(&Membership{}).
			Where("tenant_id = ?", tid).
			Select("user_id")
		return db.Where("id IN (?)", subQuery)
	}
}

type User struct {
	Version            int64  `gorm:"not null;default:0"`
	ID                 int64  `gorm:"primaryKey;autoIncrement"`
	Username           string `gorm:"column:username;uniqueIndex;type:varchar(64)"`
	Password           string `gorm:"type:varchar(255)"`
	Email              string `gorm:"type:varchar(128)"`
	Status             int    `gorm:"type:tinyint"`
	Source             string `gorm:"type:varchar(32);index;comment:'身份来源: local, ldap等'"`
	MfaType            string `gorm:"type:varchar(16);comment:'MFA类型: totp等'"`
	MfaSecret          string `gorm:"type:varchar(255);comment:'MFA密钥'"`
	Ctime              int64  `gorm:"comment:'创建时间'"`
	Utime              int64  `gorm:"comment:'更新时间'"`
	LastLoginAt        int64  `gorm:"comment:'最近登录时间'"`
	LastActiveTenantID int64  `gorm:"column:last_active_tenant_id;default:0;comment:'最近一次活跃租户ID'"`
}

type UserProfile struct {
	ID       int64  `gorm:"primaryKey;autoIncrement"`
	UserID   int64  `gorm:"uniqueIndex"`
	Nickname string `gorm:"type:varchar(64)"`
	Avatar   string `gorm:"type:varchar(255)"`
	JobTitle string `gorm:"type:varchar(128)"`
	Phone    string `gorm:"type:varchar(32)"`
}

type UserIdentity struct {
	ID         int64  `gorm:"primaryKey;autoIncrement"`
	UserID     int64  `gorm:"index:idx_user_id"`
	Provider   string `gorm:"uniqueIndex:idx_provider_identity;type:varchar(32)"`
	IdentityID string `gorm:"uniqueIndex:idx_provider_identity;type:varchar(255)"`

	LdapInfo    sqlx.JSONColumn[LdapInfo]    `gorm:"type:json" json:"ldap_info"`
	FeishuInfo  sqlx.JSONColumn[FeishuInfo]  `gorm:"type:json" json:"feishu_info"`
	WechatInfo  sqlx.JSONColumn[WechatInfo]  `gorm:"type:json" json:"wechat_info"`
	PasskeyInfo sqlx.JSONColumn[PasskeyInfo] `gorm:"type:json" json:"passkey_info"`
}

type LdapInfo struct {
	DN string `json:"dn"`
}

type WechatInfo struct {
	UserID string `json:"user_id"`
}

type FeishuInfo struct {
	OpenID  string `json:"open_id"`
	UnionID string `json:"union_id"`
	UserID  string `json:"user_id"`
}

type PasskeyInfo struct {
	PublicKey       []byte `json:"public_key"`
	AttestationType string `json:"attestation_type"`
	AAGUID          []byte `json:"aaguid"`
	SignCount       uint32 `json:"sign_count"`
	BackupEligible  bool   `json:"backup_eligible"`
	BackupState     bool   `json:"backup_state"`
	Nickname        string `json:"nickname"`
}

func (dao *userDAO) Create(ctx context.Context, u User) (int64, error) {
	now := time.Now().UnixMilli()
	u.Ctime = now
	u.Utime = now
	err := dao.db.WithContext(ctx).Create(&u).Error
	return u.ID, err
}

func (dao *userDAO) Update(ctx context.Context, u User, ui UserProfile) (int64, error) {
	err := dao.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		now := time.Now().UnixMilli()
		// 1. 更新全球 User 基础资料：采用动态构建 map，防止零值覆盖
		updateData := map[string]interface{}{
			"utime": now,
		}
		if u.Email != "" {
			updateData["email"] = u.Email
		}

		if err := tx.Model(&u).Select(lo.Keys(updateData)).Updates(updateData).Error; err != nil {
			return err
		}

		// 2. 名片 Upsert：针对 UserId 冲突则更新昵称、头像和职位
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"nickname", "avatar", "job_title"}),
		}).Create(&ui).Error
	})
	return u.ID, err
}

// FindCredentialState 仅查询认证所需的状态和版本，避免在每次会话校验时加载密码与 MFA 密钥。
func (dao *userDAO) FindCredentialState(ctx context.Context, id int64) (User, error) {
	var u User
	err := dao.db.WithContext(ctx).Select("username", "status", "version").First(&u, id).Error
	return u, err
}

// CompareAndSetStatus 同时比较原状态和版本，防止状态变回原值后接受过期操作。
func (dao *userDAO) CompareAndSetStatus(ctx context.Context, id, version int64, from, to int) (bool, error) {
	updates := map[string]any{
		"status": to,
		"utime":  time.Now().UnixMilli(),
		// 启用时也推进版本，兼容旧版本中已停用且尚未记录凭据版本的账号。
		"version": gorm.Expr("version + 1"),
	}
	result := dao.db.WithContext(ctx).Model(&User{}).Where("id = ? AND status = ? AND version = ?", id, from, version).Updates(updates)
	return result.RowsAffected == 1, result.Error
}

// CompareAndSetPassword 将密码写入和旧凭据失效放在同一次更新中，避免并发修改覆盖新密码。
func (dao *userDAO) CompareAndSetPassword(ctx context.Context, id, version int64, oldHash, newHash string) (bool, error) {
	result := dao.db.WithContext(ctx).Model(&User{}).
		Where("id = ? AND version = ? AND password = ?", id, version, oldHash).
		Updates(map[string]any{
			"password": newHash,
			"version":  gorm.Expr("version + 1"),
			"utime":    time.Now().UnixMilli(),
		})
	return result.RowsAffected == 1, result.Error
}

func (dao *userDAO) FindById(ctx context.Context, id int64) (User, error) {
	var u User
	err := dao.db.WithContext(ctx).Where("id = ?", id).First(&u).Error
	return u, err
}

func (dao *userDAO) FindByIds(ctx context.Context, ids []int64) ([]User, error) {
	var users []User
	if len(ids) == 0 {
		return users, nil
	}
	err := dao.db.WithContext(ctx).Where("id IN ?", ids).Find(&users).Error
	return users, err
}

func (dao *userDAO) FindByUsernames(ctx context.Context, usernames []string) ([]User, error) {
	var users []User
	err := dao.db.WithContext(ctx).Where("username IN ?", usernames).Find(&users).Error
	return users, err
}

func (dao *userDAO) FindByUsername(ctx context.Context, username string) (User, error) {
	var u User
	err := dao.db.WithContext(ctx).Where("username = ?", username).First(&u).Error
	return u, err
}

func (dao *userDAO) FindByEmail(ctx context.Context, email string) (User, error) {
	var u User
	err := dao.db.WithContext(ctx).Where("email = ?", email).First(&u).Error
	return u, err
}

func (dao *userDAO) FindProfileByUserId(ctx context.Context, userID int64) (UserProfile, error) {
	var ui UserProfile
	err := dao.db.WithContext(ctx).Where("user_id = ?", userID).First(&ui).Error
	return ui, err
}

func (dao *userDAO) FindProfilesByUserIds(ctx context.Context, userIDs []int64) ([]UserProfile, error) {
	var profiles []UserProfile
	if len(userIDs) == 0 {
		return profiles, nil
	}
	err := dao.db.WithContext(ctx).Where("user_id IN ?", userIDs).Find(&profiles).Error
	return profiles, err
}

func (dao *userDAO) SearchProfilesByNickname(ctx context.Context, keyword string) ([]UserProfile, error) {
	var profiles []UserProfile
	if keyword == "" {
		return profiles, nil
	}
	kw := "%" + keyword + "%"
	err := dao.db.WithContext(ctx).Where("nickname LIKE ?", kw).Find(&profiles).Error
	return profiles, err
}

func (dao *userDAO) SaveProfile(ctx context.Context, ui UserProfile) error {
	return dao.db.WithContext(ctx).Save(&ui).Error
}

func (dao *userDAO) SaveIdentity(ctx context.Context, ui UserIdentity) error {
	return dao.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "user_id"}, {Name: "provider"}},
		DoUpdates: clause.AssignmentColumns([]string{"ldap_info", "feishu_info", "wechat_info"}),
	}).Create(&ui).Error
}

func (dao *userDAO) FindIdentitiesByUserId(ctx context.Context, userID int64) ([]UserIdentity, error) {
	var identities []UserIdentity
	err := dao.db.WithContext(ctx).Where("user_id = ?", userID).Find(&identities).Error
	return identities, err
}

func (dao *userDAO) FindIdentitiesByUserIds(ctx context.Context, userIDs []int64) ([]UserIdentity, error) {
	var identities []UserIdentity
	if len(userIDs) == 0 {
		return identities, nil
	}
	err := dao.db.WithContext(ctx).Where("user_id IN ?", userIDs).Find(&identities).Error
	return identities, err
}

func (dao *userDAO) FindIdentityByExternal(ctx context.Context, provider, externalID string) (UserIdentity, error) {
	var y UserIdentity
	// 极致性能优化：抛弃了慢速且没有索引的 JSON ->> (ldap_info/feishu_info) 模糊全表匹配，
	// 直接利用已建好唯一索引的物理字段 identity_id 执行 O(1) 级主索引精准查找，彻底免除全表扫描隐患。
	err := dao.db.WithContext(ctx).
		Where("provider = ? AND identity_id = ?", provider, externalID).
		First(&y).Error
	return y, err
}

func (dao *userDAO) List(ctx context.Context, offset, limit int64, keyword string) ([]User, error) {
	var us []User
	tid := ctxutil.GetTenantID(ctx).Int64()
	db := dao.db.WithContext(ctx).Model(&User{})

	// 核心逻辑：只有在系统租户 (ID=1) 且非成员搜索场景下，才允许看到全量“国籍”用户
	if tid != ctxutil.SystemTenantID {
		db = db.Scopes(dao.membershipScope(tid))
	}

	if keyword != "" {
		db = db.Where("username LIKE ?", "%"+keyword+"%")
	}

	err := db.Offset(int(offset)).Limit(int(limit)).Order("ctime DESC").Find(&us).Error
	return us, err
}

func (dao *userDAO) Count(ctx context.Context, keyword string) (int64, error) {
	var total int64
	tid := ctxutil.GetTenantID(ctx).Int64()
	db := dao.db.WithContext(ctx).Model(&User{})

	if tid != ctxutil.SystemTenantID {
		db = db.Scopes(dao.membershipScope(tid))
	}

	if keyword != "" {
		db = db.Where("username LIKE ?", "%"+keyword+"%")
	}

	err := db.Count(&total).Error
	return total, err
}

func (dao *userDAO) Search(ctx context.Context, keyword string, offset, limit int64) ([]User, error) {
	var us []User
	tid := ctxutil.GetTenantID(ctx).Int64()
	// Search 明确用于成员授权/搜索场景，即便是系统租户也必须强制过滤，避免数据泄露
	db := dao.db.WithContext(ctx).Model(&User{}).Scopes(dao.membershipScope(tid))

	if keyword != "" {
		db = db.Where("username LIKE ?", "%"+keyword+"%")
	}

	// 增加排序，使其能替代原有的 ListMembers
	err := db.Offset(int(offset)).Limit(int(limit)).Order("ctime DESC").Find(&us).Error
	return us, err
}

func (dao *userDAO) CountSearch(ctx context.Context, keyword string) (int64, error) {
	var total int64
	tid := ctxutil.GetTenantID(ctx).Int64()
	db := dao.db.WithContext(ctx).Model(&User{}).Scopes(dao.membershipScope(tid))

	if keyword != "" {
		db = db.Where("username LIKE ?", "%"+keyword+"%")
	}

	err := db.Count(&total).Error
	return total, err
}

func (dao *userDAO) WithActiveUsers(ctx context.Context, usernames []string, fn func(context.Context) error) error {
	return withActiveUsers(ctx, dao.db, usernames, fn)
}

func withActiveUsers(ctx context.Context, db *gorm.DB, usernames []string, fn func(context.Context) error) error {
	usernames = lo.Uniq(usernames)
	if len(usernames) == 0 {
		return fn(ctx)
	}
	return doTx(ctx, db, func(txCtx context.Context) error {
		var users []User
		err := transactionDB(txCtx, db).Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("username IN ?", usernames).Order("username").Select("username", "status").Find(&users).Error
		if err != nil {
			return fmt.Errorf("锁定待授权账号: %w", err)
		}
		if len(users) != len(usernames) {
			return errs.ErrInvalidUser
		}
		for _, user := range users {
			if (domain.User{Status: domain.Status(user.Status)}).IsDisabled() {
				return errs.ErrUserDisabled
			}
		}
		return fn(txCtx)
	})
}

// WithDeletingUser 锁定主体，避免重试与正在进行的清理同时撤销同名主体授权。
func (dao *userDAO) WithDeletingUser(ctx context.Context, id int64, cleanup func(context.Context) error) error {
	return doTx(ctx, dao.db, func(txCtx context.Context) error {
		var u User
		err := transactionDB(txCtx, dao.db).Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "status").First(&u, id).Error
		if err != nil {
			// 并发删除时若另一事务已清理并提交，视为幂等完成
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return fmt.Errorf("锁定待删除账号: %w", err)
		}
		if u.Status != int(domain.StatusDeleting) {
			return errs.ErrUserStateChanged
		}
		return cleanup(txCtx)
	})
}

// Purge 在同一事务内清除身份绑定、名片与用户主体，
// 避免只删主体导致同名账号重建后继承旧身份，或残留唯一键阻塞重新入职
func (dao *userDAO) Purge(ctx context.Context, id int64) error {
	return doTx(ctx, dao.db, func(txCtx context.Context) error {
		tx := transactionDB(txCtx, dao.db)
		if err := tx.Where("user_id = ?", id).Delete(&UserIdentity{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", id).Delete(&UserProfile{}).Error; err != nil {
			return err
		}
		return tx.Delete(&User{}, id).Error
	})
}

func (dao *userDAO) FindUsersByUsernames(ctx context.Context, usernames []string) ([]User, error) {
	var users []User
	if len(usernames) == 0 {
		return users, nil
	}
	err := transactionDB(ctx, dao.db).Where("username IN ?", usernames).Find(&users).Error
	return users, err
}

func (dao *userDAO) GetAttachedUsersWithFilter(ctx context.Context, roleCode string, offset, limit int64, keyword string) ([]User, int64, error) {
	var (
		us    []User
		total int64
	)

	tid := ctxutil.GetTenantID(ctx).Int64()

	// 1. 构造内部关联子查询：从 casbin_rule 中获取该角色关联该用户的时间 (存放在 v3)
	subQueryExpr := dao.db.Table("casbin_rule").
		Select("CAST(v3 AS SIGNED)").
		Where("REPLACE(casbin_rule.v0, ?, '') = user.username", domain.PrefixUser).
		Where("ptype = 'g' AND v1 = ? AND v2 = ?", domain.RoleSubject(roleCode), tid)

	// 2. 构造过滤子查询：找出该租户下关联该角色的所有用户标识 (v0)
	filterSubQuery := dao.db.Table("casbin_rule").
		Select("REPLACE(v0, ?, '')", domain.PrefixUser).
		Where("ptype = 'g' AND v1 = ? AND v2 = ?", domain.RoleSubject(roleCode), tid)

	// 3. 主查询：构建基础过滤查询（不带 Select 关联子查询，专用于 Count 计算）
	baseQuery := dao.db.WithContext(ctx).Model(&User{}).
		Where("username IN (?)", filterSubQuery)

	if keyword != "" {
		kw := "%" + keyword + "%"
		baseQuery = baseQuery.Where("username LIKE ?", kw)
	}

	err := baseQuery.Count(&total).Error
	if err != nil || total == 0 {
		return nil, 0, err
	}

	// 4. 将关联子查询结果注入 Select 字段，执行具体的分页与 Order 详情获取
	err = baseQuery.Select("*, (?) AS ctime", subQueryExpr).
		Offset(int(offset)).Limit(int(limit)).
		Order("ctime DESC").Find(&us).Error

	return us, total, err
}

func (dao *userDAO) BatchUpsertUsers(ctx context.Context, users []User) error {
	if len(users) == 0 {
		return nil
	}
	now := time.Now().UnixMilli()
	for i := range users {
		if users[i].Ctime == 0 {
			users[i].Ctime = now
		}
		users[i].Utime = now
	}
	// 鲁棒性优化：升级为 CreateInBatches 分批，抗击超大型同步压力
	return dao.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "username"}},
		DoUpdates: clause.AssignmentColumns([]string{"email", "source", "utime"}),
	}).CreateInBatches(users, 100).Error
}

func (dao *userDAO) BatchUpsertProfilesAndIdentities(ctx context.Context, profiles []UserProfile, identities []UserIdentity) error {
	return dao.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// 鲁棒性优化：使用 CreateInBatches(..., 100) 分批执行，规避了大批量三方用户同步时
		// 因单条 SQL 占位符超标 (MySQL 65535 参数限制) 或 packet 过大引发的事务崩溃。
		if len(profiles) > 0 {
			if err := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "user_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"nickname", "avatar", "job_title", "phone"}),
			}).CreateInBatches(profiles, 100).Error; err != nil {
				return err
			}
		}

		if len(identities) > 0 {
			if err := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "provider"}, {Name: "identity_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"ldap_info", "feishu_info", "wechat_info", "passkey_info"}),
			}).CreateInBatches(identities, 100).Error; err != nil {
				return err
			}
		}

		return nil
	})
}

// UpdateMfa 更新用户 MFA 绑定信息
func (dao *userDAO) UpdateMfa(ctx context.Context, id int64, mfaType, mfaSecret string) error {
	now := time.Now().UnixMilli()
	return dao.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Updates(map[string]interface{}{
		"mfa_type":   mfaType,
		"mfa_secret": mfaSecret,
		"utime":      now,
	}).Error
}

func (dao *userDAO) UpdateLastLoginAt(ctx context.Context, id int64, loginAt int64) error {
	return dao.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("last_login_at", loginAt).Error
}

func (dao *userDAO) UpdateLastActiveTenantID(ctx context.Context, id int64, tenantID int64) error {
	return dao.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("last_active_tenant_id", tenantID).Error
}

func (dao *userDAO) DeleteIdentity(ctx context.Context, userID int64, provider, identityID string) error {
	if userID == 0 || provider == "" {
		return nil
	}
	db := dao.db.WithContext(ctx).Where("user_id = ? AND provider = ?", userID, provider)
	if identityID != "" {
		db = db.Where("identity_id = ?", identityID)
	}
	return db.Delete(&UserIdentity{}).Error
}

func (dao *userDAO) FindByIdentity(ctx context.Context, provider, identityID string) (User, UserProfile, []UserIdentity, error) {
	var ui UserIdentity
	// 1. 查找身份标识
	err := dao.db.WithContext(ctx).Where("provider = ? AND identity_id = ?", provider, identityID).First(&ui).Error
	if err != nil {
		return User{}, UserProfile{}, nil, err
	}

	// 2. 查找基础用户
	var u User
	err = dao.db.WithContext(ctx).Where("id = ?", ui.UserID).First(&u).Error
	if err != nil {
		return User{}, UserProfile{}, nil, err
	}

	// 3. 查找名片
	var up UserProfile
	_ = dao.db.WithContext(ctx).Where("user_id = ?", u.ID).First(&up).Error

	// 4. 查找该用户的所有身份（用于 WebAuthn 校验）
	var ids []UserIdentity
	_ = dao.db.WithContext(ctx).Where("user_id = ?", u.ID).Find(&ids).Error

	return u, up, ids, nil
}

func (dao *userDAO) FindIdentitiesByUserID(ctx context.Context, userID int64, provider string) ([]UserIdentity, error) {
	var uis []UserIdentity
	if userID == 0 {
		return uis, nil
	}
	db := dao.db.WithContext(ctx).Where("user_id = ?", userID)
	if provider != "" {
		db = db.Where("provider = ?", provider)
	}
	err := db.Find(&uis).Error
	return uis, err
}

func (dao *userDAO) FindByIdentities(ctx context.Context, identityType string, values []string) ([]User, error) {
	if len(values) == 0 {
		return nil, nil
	}

	switch identityType {
	case "", "username":
		return dao.FindByUsernames(ctx, values)
	case "email":
		var users []User
		err := dao.db.WithContext(ctx).Where("email IN ?", values).Find(&users).Error
		return users, err
	case "phone":
		return dao.findUsersBySubQuery(ctx, dao.db.Session(&gorm.Session{}).Model(&UserProfile{}).
			Where("phone IN ?", values).Select("user_id"))
	case "feishu.user_id":
		return dao.findUsersByProviderIdentity(ctx, "feishu", values)
	case "wechat.user_id":
		return dao.findUsersByProviderIdentity(ctx, "wechat", values)
	case "feishu.union_id":
		// 兼容 MySQL 与内存 SQLite 测试方言的 JSON 字段提取语法
		jsonExpr := "JSON_EXTRACT(feishu_info, '$.union_id') IN ?"
		if dao.db.Dialector.Name() == "mysql" {
			jsonExpr = "JSON_UNQUOTE(JSON_EXTRACT(feishu_info, '$.union_id')) IN ?"
		}
		return dao.findUsersBySubQuery(ctx, dao.db.Session(&gorm.Session{}).Model(&UserIdentity{}).
			Where("provider = ?", "feishu").Where(jsonExpr, values).Select("user_id"))
	default:
		return nil, fmt.Errorf("不支持的身份标识类型: %s", identityType)
	}
}

func (dao *userDAO) findUsersByProviderIdentity(ctx context.Context, provider string, values []string) ([]User, error) {
	return dao.findUsersBySubQuery(ctx, dao.db.Session(&gorm.Session{}).Model(&UserIdentity{}).
		Where("provider = ? AND identity_id IN ?", provider, values).
		Select("user_id"))
}

func (dao *userDAO) findUsersBySubQuery(ctx context.Context, subQuery *gorm.DB) ([]User, error) {
	var users []User
	err := dao.db.WithContext(ctx).Where("id IN (?)", subQuery).Find(&users).Error
	return users, err
}
