package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/repository/cache"
	"github.com/Duke1616/eiam/internal/repository/dao"
	"github.com/Duke1616/eiam/pkg/sqlx"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gotomicro/ego/core/elog"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
	"gorm.io/gorm"
)

// IUserRepository 用户仓储接口
//
//go:generate mockgen -package=repomocks -destination=./mocks/user.mock.go github.com/Duke1616/eiam/internal/repository IUserRepository
type IUserRepository interface {
	// WithActiveUsers 让授权写入与账号生命周期操作共用主体锁。
	WithActiveUsers(ctx context.Context, usernames []string, fn func(context.Context) error) error
	// CompareAndSetPassword 仅在旧哈希与版本匹配时写入新密码，并推进版本以撤销旧凭据。
	// 返回 false 且无错误表示更新条件未命中。
	CompareAndSetPassword(ctx context.Context, id, version int64, oldHash, newHash string) (bool, error)
	// WithDeletingUser 锁定删除中的账号，并将同库清理纳入同一事务，避免并发清理同一账号。
	WithDeletingUser(ctx context.Context, id int64, cleanup func(context.Context) error) error
	// CompareAndSetStatus 同时比较原状态和版本，防止账号回到原状态后仍接受过期操作。
	// 返回 false 且无错误表示更新条件未命中。
	CompareAndSetStatus(ctx context.Context, id, version int64, from, to domain.Status) (bool, error)
	// Create 创建新用户
	Create(ctx context.Context, u domain.User) (int64, error)
	// FindById 根据 ID 查找用户 (含全量关联信息)
	FindById(ctx context.Context, id int64) (domain.User, error)
	// FindCredentialState 读取账号状态、凭据版本与用户名快照（优先走缓存）
	FindCredentialState(ctx context.Context, id int64) (domain.CredentialState, error)
	// ReadCredentialState 直接读取数据库状态，供必须即时感知账号撤销的验票入口使用。
	ReadCredentialState(ctx context.Context, id int64) (domain.CredentialState, error)
	// FindByIds 批量根据 ID 获取基础用户对象
	FindByIds(ctx context.Context, ids []int64) ([]domain.User, error)
	// FindByUsername 根据用户名查找用户
	FindByUsername(ctx context.Context, username string) (domain.User, error)
	// FindByUsernames 根据用户名查找用户
	FindByUsernames(ctx context.Context, usernames []string) ([]domain.User, error)
	// FindByEmail 根据邮箱查找用户
	FindByEmail(ctx context.Context, email string) (domain.User, error)
	// FindByIdentities 按外部身份标识类型与值列表批量查找用户
	FindByIdentities(ctx context.Context, identityType string, values []string) ([]domain.User, error)

	// Update 更新用户信息
	Update(ctx context.Context, u domain.User) (int64, error)
	// FindUserByIdentity 根据身份源标识查找用户
	FindUserByIdentity(ctx context.Context, provider, identityKey string) (domain.User, error)
	// SaveIdentity 绑定/更新用户第三方身份信息
	SaveIdentity(ctx context.Context, ui domain.UserIdentity) error

	// List 分页模糊查询用户列表
	List(ctx context.Context, offset, limit int64, keyword string) ([]domain.User, error)
	// Count 统计搜索结果总数
	Count(ctx context.Context, keyword string) (int64, error)
	// Search 根据关键字模糊搜索当前租户成员用户
	Search(ctx context.Context, keyword string, offset, limit int64) ([]domain.User, error)
	// CountSearch 根据关键字统计当前租户成员搜索结果总数
	CountSearch(ctx context.Context, keyword string) (int64, error)
	// GetAttachedUsersWithFilter 分页获取关联角色的用户详情，支持关键词过滤
	GetAttachedUsersWithFilter(ctx context.Context, roleCode string, offset, limit int64, keyword string) ([]domain.User, int64, error)
	// UpdateLastLoginAt 更新最近登录时间
	UpdateLastLoginAt(ctx context.Context, id int64, loginAt int64) error
	// UpdateLastActiveTenantID 更新用户最近一次活跃租户 ID
	UpdateLastActiveTenantID(ctx context.Context, id int64, tenantID int64) error
	// Purge 彻底清除用户主体及其名片、外部身份绑定
	Purge(ctx context.Context, id int64) error
	// BatchUpsert 批量 Upsert 用户数据
	BatchUpsert(ctx context.Context, users []domain.User) error
	// CheckUsersExist 批量检查用户名是否已经在系统中存在
	CheckUsersExist(ctx context.Context, usernames []string) (map[string]bool, error)
	// FindUsersByUsernames 批量根据用户名查找用户
	FindUsersByUsernames(ctx context.Context, usernames []string) ([]domain.User, error)
	// DeleteIdentity 解除身份源绑定
	DeleteIdentity(ctx context.Context, uid int64, provider, identityID string) error
	// FindIdentitiesByUserID 根据用户 ID 和提供商查询身份列表
	FindIdentitiesByUserID(ctx context.Context, userID int64, provider string) ([]domain.UserIdentity, error)
	// IsLocked 检查用户是否处于锁定状态
	IsLocked(ctx context.Context, username string) (bool, error)
	// IncFailedAttempts 增加失败次数，若达到阈值则自动锁定
	IncFailedAttempts(ctx context.Context, username string, maxAttempts int, lockoutMinutes int) (int64, error)
	// ClearFailedAttempts 登录成功后清除失败计数和锁定
	ClearFailedAttempts(ctx context.Context, username string) error
	// FindByIdentity 根据身份标识查找关联的完整用户
	FindByIdentity(ctx context.Context, provider, identityID string) (domain.User, error)
	// SetBindState 存储临时绑定状态 (5分钟过期)
	SetBindState(ctx context.Context, token string, ident domain.OidcIdentity) error
	// GetBindState 获取并删除临时绑定状态
	GetBindState(ctx context.Context, token string) (domain.OidcIdentity, error)
	// SetPasskeyState 存储 WebAuthn 握手过程中的挑战值与会话上下文
	SetPasskeyState(ctx context.Context, token string, data webauthn.SessionData) error
	// GetPasskeyState 获取并删除 Passkey 状态，防止重放攻击
	GetPasskeyState(ctx context.Context, token string) (webauthn.SessionData, error)
	// SetMfaToken 存储 MFA 临时令牌 (5分钟过期)
	SetMfaToken(ctx context.Context, token string, challenge domain.MfaChallenge) error
	// GetMfaToken 读取挑战绑定的账号和版本，以便拒绝版本已变更的旧挑战。
	GetMfaToken(ctx context.Context, token string) (domain.MfaChallenge, error)
	// DeleteMfaToken 使挑战失效，并清除关联的验证码尝试记录。
	DeleteMfaToken(ctx context.Context, token string) error
	// IncMfaAttempts 递增并返回挑战的尝试次数，供服务层判断是否耗尽重试机会。
	IncMfaAttempts(ctx context.Context, token string) (int, error)
	// UpdateMfa 更新用户 MFA 绑定信息
	UpdateMfa(ctx context.Context, id int64, mfaType, mfaSecret string) error
}

type userRepository struct {
	dao   dao.IUserDAO
	tdao  dao.ITenantDAO
	cache cache.IUserCache
}

func NewUserRepository(d dao.IUserDAO, td dao.ITenantDAO, c cache.IUserCache) IUserRepository {
	return &userRepository{
		dao:   d,
		tdao:  td,
		cache: c,
	}
}

func (repo *userRepository) Create(ctx context.Context, u domain.User) (int64, error) {
	id, err := repo.dao.Create(ctx, repo.toEntity(u))
	if err != nil {
		return 0, err
	}

	err = repo.dao.SaveProfile(ctx, dao.UserProfile{
		UserID:   id,
		Nickname: u.Profile.Nickname,
		Avatar:   u.Profile.Avatar,
		JobTitle: u.Profile.JobTitle,
		Phone:    u.Profile.Phone,
	})

	return id, err
}

func (repo *userRepository) FindById(ctx context.Context, id int64) (domain.User, error) {
	u, err := repo.dao.FindById(ctx, id)
	if err != nil {
		return domain.User{}, err
	}
	return repo.fullHydration(ctx, u)
}

func (repo *userRepository) FindByIds(ctx context.Context, ids []int64) ([]domain.User, error) {
	users, err := repo.dao.FindByIds(ctx, ids)
	if err != nil {
		return nil, err
	}
	return repo.batchHydration(ctx, users)
}

func (repo *userRepository) FindByUsername(ctx context.Context, username string) (domain.User, error) {
	u, err := repo.dao.FindByUsername(ctx, username)
	if err != nil {
		return domain.User{}, err
	}
	return repo.fullHydration(ctx, u)
}

func (repo *userRepository) FindByUsernames(ctx context.Context, usernames []string) ([]domain.User, error) {
	users, err := repo.dao.FindByUsernames(ctx, usernames)
	if err != nil {
		return nil, err
	}
	return repo.batchHydration(ctx, users)
}

func (repo *userRepository) FindByIdentities(ctx context.Context, identityType string, values []string) ([]domain.User, error) {
	users, err := repo.dao.FindByIdentities(ctx, identityType, values)
	if err != nil {
		return nil, err
	}
	return repo.batchHydration(ctx, users)
}

func (repo *userRepository) FindByEmail(ctx context.Context, email string) (domain.User, error) {
	u, err := repo.dao.FindByEmail(ctx, email)
	if err != nil {
		return domain.User{}, err
	}
	return repo.fullHydration(ctx, u)
}

func (repo *userRepository) fullHydration(ctx context.Context, u dao.User) (domain.User, error) {
	var (
		eg         errgroup.Group
		up         dao.UserProfile
		identities []dao.UserIdentity
	)

	eg.Go(func() error {
		var err error
		up, err = repo.dao.FindProfileByUserId(ctx, u.ID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	})

	eg.Go(func() error {
		var err error
		identities, err = repo.dao.FindIdentitiesByUserId(ctx, u.ID)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	})

	if err := eg.Wait(); err != nil {
		return domain.User{}, err
	}

	return repo.toDomain(u, up, identities), nil
}

func (repo *userRepository) WithActiveUsers(ctx context.Context, usernames []string, fn func(context.Context) error) error {
	return repo.dao.WithActiveUsers(ctx, usernames, fn)
}

func (repo *userRepository) FindCredentialState(ctx context.Context, id int64) (domain.CredentialState, error) {
	if repo.cache != nil {
		if state, err := repo.cache.GetCredentialState(ctx, id); err == nil {
			return state, nil
		}
	}
	state, err := repo.ReadCredentialState(ctx, id)
	if err != nil {
		return domain.CredentialState{}, err
	}
	if repo.cache != nil {
		_ = repo.cache.SetCredentialState(ctx, id, state)
	}
	return state, nil
}

func (repo *userRepository) ReadCredentialState(ctx context.Context, id int64) (domain.CredentialState, error) {
	u, err := repo.dao.FindCredentialState(ctx, id)
	if err != nil {
		return domain.CredentialState{}, fmt.Errorf("读取用户凭据状态: %w", err)
	}
	return domain.CredentialState{
		Username: u.Username,
		Status:   domain.Status(u.Status),
		Version:  u.Version,
	}, nil
}

func (repo *userRepository) deleteCredentialState(ctx context.Context, id int64) error {
	if repo.cache == nil {
		return nil
	}
	err := repo.cache.DeleteCredentialState(ctx, id)
	if err != nil {
		// 瞬时抖动时立即重试一次，避免状态变更后旧缓存残留放行
		err = repo.cache.DeleteCredentialState(ctx, id)
	}
	if err != nil {
		elog.DefaultLogger.Error("驱逐用户凭据状态缓存失败",
			elog.Int64("user_id", id),
			elog.FieldErr(err),
		)
	}
	return err
}

func (repo *userRepository) CompareAndSetStatus(ctx context.Context, id, version int64, from, to domain.Status) (bool, error) {
	changed, err := repo.dao.CompareAndSetStatus(ctx, id, version, int(from), int(to))
	if err == nil && changed {
		if cacheErr := repo.deleteCredentialState(ctx, id); cacheErr != nil {
			return true, cacheErr
		}
	}
	return changed, err
}

func (repo *userRepository) CompareAndSetPassword(ctx context.Context, id, version int64, oldHash, newHash string) (bool, error) {
	changed, err := repo.dao.CompareAndSetPassword(ctx, id, version, oldHash, newHash)
	if err == nil && changed {
		if cacheErr := repo.deleteCredentialState(ctx, id); cacheErr != nil {
			return true, cacheErr
		}
	}
	return changed, err
}

func (repo *userRepository) Update(ctx context.Context, u domain.User) (int64, error) {
	return repo.dao.Update(ctx, repo.toEntity(u), dao.UserProfile{
		UserID:   u.ID,
		Nickname: u.Profile.Nickname,
		Avatar:   u.Profile.Avatar,
		JobTitle: u.Profile.JobTitle,
		Phone:    u.Profile.Phone,
	})
}

func (repo *userRepository) FindUserByIdentity(ctx context.Context, provider, identityKey string) (domain.User, error) {
	y, err := repo.dao.FindIdentityByExternal(ctx, provider, identityKey)
	if err != nil {
		return domain.User{}, err
	}
	return repo.FindById(ctx, y.UserID)
}

func (repo *userRepository) SaveIdentity(ctx context.Context, ui domain.UserIdentity) error {
	identity := dao.UserIdentity{
		UserID:     ui.UserID,
		Provider:   ui.Provider,
		IdentityID: ui.IdentityKey(),
	}

	switch ui.Provider {
	case "ldap":
		identity.LdapInfo = sqlx.JSONColumn[dao.LdapInfo]{Val: dao.LdapInfo(ui.LdapInfo), Valid: true}
	case "wechat":
		identity.WechatInfo = sqlx.JSONColumn[dao.WechatInfo]{Val: dao.WechatInfo(ui.WechatInfo), Valid: true}
	case "feishu":
		identity.FeishuInfo = sqlx.JSONColumn[dao.FeishuInfo]{Val: dao.FeishuInfo(ui.FeishuInfo), Valid: true}
	case "passkey":
		identity.PasskeyInfo = sqlx.JSONColumn[dao.PasskeyInfo]{Val: dao.PasskeyInfo(ui.PasskeyInfo), Valid: true}
	}

	return repo.dao.SaveIdentity(ctx, identity)
}

func (repo *userRepository) List(ctx context.Context, offset, limit int64, keyword string) ([]domain.User, error) {
	us, err := repo.dao.List(ctx, offset, limit, keyword)
	if err != nil {
		return nil, err
	}
	return repo.batchHydration(ctx, us)
}

func (repo *userRepository) Count(ctx context.Context, keyword string) (int64, error) {
	return repo.dao.Count(ctx, keyword)
}

func (repo *userRepository) Search(ctx context.Context, keyword string, offset, limit int64) ([]domain.User, error) {
	users, err := repo.dao.Search(ctx, keyword, offset, limit)
	if err != nil {
		return nil, err
	}

	return repo.batchHydration(ctx, users)
}

func (repo *userRepository) CountSearch(ctx context.Context, keyword string) (int64, error) {
	return repo.dao.CountSearch(ctx, keyword)
}

func (repo *userRepository) GetAttachedUsersWithFilter(ctx context.Context, roleCode string, offset, limit int64, keyword string) ([]domain.User, int64, error) {
	users, total, err := repo.dao.GetAttachedUsersWithFilter(ctx, roleCode, offset, limit, keyword)
	if err != nil {
		return nil, 0, err
	}

	res, err := repo.batchHydration(ctx, users)
	return res, total, err
}

func (repo *userRepository) batchHydration(ctx context.Context, users []dao.User) ([]domain.User, error) {
	if len(users) == 0 {
		return []domain.User{}, nil
	}

	// 1. 收集所有 user_id
	userIDs := make([]int64, 0, len(users))
	for _, u := range users {
		userIDs = append(userIDs, u.ID)
	}

	// 2. 并行批量查询 profiles 和 identities
	var (
		eg            errgroup.Group
		profiles      []dao.UserProfile
		allIdentities []dao.UserIdentity
	)

	eg.Go(func() error {
		var err error
		profiles, err = repo.dao.FindProfilesByUserIds(ctx, userIDs)
		return err
	})

	eg.Go(func() error {
		var err error
		allIdentities, err = repo.dao.FindIdentitiesByUserIds(ctx, userIDs)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nil, err
	}

	// 3. 构建 user_id -> profile 映射
	userToProfile := make(map[int64]dao.UserProfile)
	for _, p := range profiles {
		userToProfile[p.UserID] = p
	}

	// 4. 构建 user_id -> identities 映射
	userToIdentities := make(map[int64][]dao.UserIdentity)
	for _, identity := range allIdentities {
		userToIdentities[identity.UserID] = append(userToIdentities[identity.UserID], identity)
	}

	// 5. 组装结果
	res := make([]domain.User, 0, len(users))
	for _, u := range users {
		profile := userToProfile[u.ID]
		identities := userToIdentities[u.ID]

		res = append(res, repo.toDomain(u, profile, identities))
	}

	return res, nil
}

func (repo *userRepository) toDomain(u dao.User, up dao.UserProfile, ids []dao.UserIdentity) domain.User {
	identities := make([]domain.UserIdentity, 0, len(ids))
	for _, id := range ids {
		identities = append(identities, domain.UserIdentity{
			ID:          id.ID,
			UserID:      id.UserID,
			Provider:    id.Provider,
			IdentityID:  id.IdentityID,
			LdapInfo:    domain.LdapInfo(id.LdapInfo.Val),
			WechatInfo:  domain.WechatInfo(id.WechatInfo.Val),
			FeishuInfo:  domain.FeishuInfo(id.FeishuInfo.Val),
			PasskeyInfo: domain.PasskeyInfo(id.PasskeyInfo.Val),
		})

	}

	return domain.User{
		ID:                 u.ID,
		Username:           u.Username,
		Password:           u.Password,
		Email:              u.Email,
		Status:             domain.Status(u.Status),
		Source:             domain.Source(u.Source),
		MfaType:            u.MfaType,
		MfaSecret:          u.MfaSecret,
		Ctime:              u.Ctime,
		Utime:              u.Utime,
		Version:            u.Version,
		LastLoginAt:        u.LastLoginAt,
		LastActiveTenantID: u.LastActiveTenantID,
		Profile: domain.UserProfile{
			UserID:   up.UserID,
			Nickname: up.Nickname,
			Avatar:   up.Avatar,
			JobTitle: up.JobTitle,
			Phone:    up.Phone,
		},
		Identities: identities,
	}
}

func (repo *userRepository) toEntity(u domain.User) dao.User {
	return dao.User{
		ID:                 u.ID,
		Username:           u.Username,
		Password:           u.Password,
		Email:              u.Email,
		Status:             int(u.Status),
		Source:             string(u.Source),
		MfaType:            u.MfaType,
		MfaSecret:          u.MfaSecret,
		Ctime:              u.Ctime,
		Utime:              u.Utime,
		LastLoginAt:        u.LastLoginAt,
		LastActiveTenantID: u.LastActiveTenantID,
	}
}

// UpdateMfa 更新用户 MFA 绑定信息
func (repo *userRepository) UpdateMfa(ctx context.Context, id int64, mfaType, mfaSecret string) error {
	return repo.dao.UpdateMfa(ctx, id, mfaType, mfaSecret)
}

func (repo *userRepository) UpdateLastLoginAt(ctx context.Context, id int64, loginAt int64) error {
	return repo.dao.UpdateLastLoginAt(ctx, id, loginAt)
}

func (repo *userRepository) UpdateLastActiveTenantID(ctx context.Context, id int64, tenantID int64) error {
	return repo.dao.UpdateLastActiveTenantID(ctx, id, tenantID)
}

func (repo *userRepository) WithDeletingUser(ctx context.Context, id int64, cleanup func(context.Context) error) error {
	return repo.dao.WithDeletingUser(ctx, id, cleanup)
}

func (repo *userRepository) Purge(ctx context.Context, id int64) error {
	if err := repo.dao.Purge(ctx, id); err != nil {
		return err
	}
	return repo.deleteCredentialState(ctx, id)
}

func (repo *userRepository) DeleteIdentity(ctx context.Context, uid int64, provider, identityID string) error {
	return repo.dao.DeleteIdentity(ctx, uid, provider, identityID)
}

func (repo *userRepository) BatchUpsert(ctx context.Context, users []domain.User) error {
	if len(users) == 0 {
		return nil
	}

	daoUsers := lo.Map(users, func(u domain.User, _ int) dao.User { return repo.toEntity(u) })
	usernames := lo.Map(users, func(u domain.User, _ int) string { return u.Username })

	// 1. 批量同步基础用户
	if err := repo.dao.BatchUpsertUsers(ctx, daoUsers); err != nil {
		return err
	}

	// 2. 获取最新 ID 映射
	savedUsers, err := repo.dao.FindUsersByUsernames(ctx, usernames)
	if err != nil {
		return err
	}

	idMap := lo.SliceToMap(savedUsers, func(u dao.User) (string, int64) {
		return u.Username, u.ID
	})

	// 3. 构建关联数据
	profiles := lo.FilterMap(users, func(u domain.User, _ int) (dao.UserProfile, bool) {
		uid, ok := idMap[u.Username]
		return dao.UserProfile{
			UserID:   uid,
			Nickname: u.Profile.Nickname,
			Avatar:   u.Profile.Avatar,
			JobTitle: u.Profile.JobTitle,
		}, ok
	})

	identities := lo.FlatMap(users, func(u domain.User, _ int) []dao.UserIdentity {
		uid, ok := idMap[u.Username]
		if !ok {
			return nil
		}

		return lo.Map(u.Identities, func(id domain.UserIdentity, _ int) dao.UserIdentity {
			identity := dao.UserIdentity{
				UserID:     uid,
				Provider:   id.Provider,
				IdentityID: id.IdentityKey(),
			}

			switch id.Provider {
			case "ldap":
				identity.LdapInfo = sqlx.JSONColumn[dao.LdapInfo]{Val: dao.LdapInfo(id.LdapInfo), Valid: true}
			case "wechat":
				identity.WechatInfo = sqlx.JSONColumn[dao.WechatInfo]{Val: dao.WechatInfo(id.WechatInfo), Valid: true}
			case "feishu":
				identity.FeishuInfo = sqlx.JSONColumn[dao.FeishuInfo]{Val: dao.FeishuInfo(id.FeishuInfo), Valid: true}
			case "passkey":
				identity.PasskeyInfo = sqlx.JSONColumn[dao.PasskeyInfo]{Val: dao.PasskeyInfo(id.PasskeyInfo), Valid: true}
			}

			return identity
		})
	})

	// 4. 批量同步关联数据
	return repo.dao.BatchUpsertProfilesAndIdentities(ctx, profiles, identities)
}

func (repo *userRepository) CheckUsersExist(ctx context.Context, usernames []string) (map[string]bool, error) {
	if len(usernames) == 0 {
		return map[string]bool{}, nil
	}
	exists, err := repo.dao.FindUsersByUsernames(ctx, usernames)
	if err != nil {
		return nil, err
	}

	res := make(map[string]bool, len(exists))
	for _, u := range exists {
		res[u.Username] = true
	}
	return res, nil
}
func (repo *userRepository) FindUsersByUsernames(ctx context.Context, usernames []string) ([]domain.User, error) {
	users, err := repo.dao.FindUsersByUsernames(ctx, usernames)
	if err != nil {
		return nil, err
	}

	return lo.Map(users, func(u dao.User, _ int) domain.User {
		return domain.User{
			ID:       u.ID,
			Username: u.Username,
		}
	}), nil
}

func (repo *userRepository) IsLocked(ctx context.Context, username string) (bool, error) {
	return repo.cache.IsLocked(ctx, username)
}

func (repo *userRepository) IncFailedAttempts(ctx context.Context, username string, maxAttempts int, lockoutMinutes int) (int64, error) {
	// 失败计数保留 24 小时
	attempts, err := repo.cache.IncFailedAttempts(ctx, username, 24*time.Hour)
	if err != nil {
		return 0, err
	}

	// 达到阈值，触发锁定
	if attempts >= int64(maxAttempts) {
		_ = repo.cache.SetLockout(ctx, username, time.Duration(lockoutMinutes)*time.Minute)
	}

	return attempts, nil
}

func (repo *userRepository) ClearFailedAttempts(ctx context.Context, username string) error {
	return repo.cache.ClearFailedAttempts(ctx, username)
}

func (repo *userRepository) FindByIdentity(ctx context.Context, provider, identityID string) (domain.User, error) {
	u, up, ids, err := repo.dao.FindByIdentity(ctx, provider, identityID)
	if err != nil {
		return domain.User{}, err
	}

	return repo.toDomain(u, up, ids), nil
}

func (repo *userRepository) SetBindState(ctx context.Context, token string, ident domain.OidcIdentity) error {
	return repo.cache.SetBindState(ctx, token, ident)
}

func (repo *userRepository) GetBindState(ctx context.Context, token string) (domain.OidcIdentity, error) {
	return repo.cache.GetBindState(ctx, token)
}

func (repo *userRepository) SetPasskeyState(ctx context.Context, token string, data webauthn.SessionData) error {
	return repo.cache.SetPasskeyState(ctx, token, data)
}

func (repo *userRepository) GetPasskeyState(ctx context.Context, token string) (webauthn.SessionData, error) {
	return repo.cache.GetPasskeyState(ctx, token)
}

func (repo *userRepository) FindIdentitiesByUserID(ctx context.Context, userID int64, provider string) ([]domain.UserIdentity, error) {
	uis, err := repo.dao.FindIdentitiesByUserID(ctx, userID, provider)
	if err != nil {
		return nil, err
	}

	return lo.Map(uis, func(id dao.UserIdentity, _ int) domain.UserIdentity {
		identity := domain.UserIdentity{
			UserID:     id.UserID,
			Provider:   id.Provider,
			IdentityID: id.IdentityID,
		}
		switch id.Provider {
		case "passkey":
			identity.PasskeyInfo = domain.PasskeyInfo(id.PasskeyInfo.Val)
		}
		return identity
	}), nil
}

func (repo *userRepository) SetMfaToken(ctx context.Context, token string, challenge domain.MfaChallenge) error {
	return repo.cache.SetMfaToken(ctx, token, challenge)
}

func (repo *userRepository) GetMfaToken(ctx context.Context, token string) (domain.MfaChallenge, error) {
	return repo.cache.GetMfaToken(ctx, token)
}

func (repo *userRepository) DeleteMfaToken(ctx context.Context, token string) error {
	return repo.cache.DeleteMfaToken(ctx, token)
}

func (repo *userRepository) IncMfaAttempts(ctx context.Context, token string) (int, error) {
	return repo.cache.IncMfaAttempts(ctx, token)
}
