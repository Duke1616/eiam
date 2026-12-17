package tenant

import (
	"context"
	"errors"
	"strconv"
	"time"

	"fmt"
	"github.com/Duke1616/eiam/internal/domain"
	"github.com/Duke1616/eiam/internal/errs"
	"github.com/Duke1616/eiam/internal/repository"
	"github.com/Duke1616/eiam/internal/service/role"
	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/casbin/casbin/v2"
	"github.com/samber/lo"
	"golang.org/x/sync/errgroup"
)

// ITenantService 租户业务接口
//
//go:generate mockgen -source=./tenant.go -package=tenantmocks -destination=./mocks/tenant.mock.go -typed ITenantService
type ITenantService interface {
	// CreateTenant 创建一个租户空间
	CreateTenant(ctx context.Context, name, code, username string, userID int64) (int64, error)
	// InitPersonalTenant 为新用户初始化个人空间 (注册即拥有)
	InitPersonalTenant(ctx context.Context, userId int64, username string) (int64, error)
	// GetTenantsByUserId 查看用户属于哪些空间 (用于登录后选定或切换)
	GetTenantsByUserId(ctx context.Context, userId int64) ([]domain.Tenant, error)
	// CheckUserTenantAccess 校验用户是否有权进入该租户空间
	CheckUserTenantAccess(ctx context.Context, userId int64) (bool, error)
	// GetAttachedTenantsWithFilter 分页查看用户所属租户
	GetAttachedTenantsWithFilter(ctx context.Context, userId, tid, offset, limit int64, keyword string) ([]domain.Tenant, int64, error)
	// List 分页查看所有租户列表
	List(ctx context.Context, offset, limit int64, keyword string) ([]domain.Tenant, int64, error)
	// ListByIDs 批量查看指定租户
	ListByIDs(ctx context.Context, ids []int64) ([]domain.Tenant, error)
	// Update 更新租户基本信息
	Update(ctx context.Context, t domain.Tenant) error
	// Delete 删除租户 (通常为逻辑删除)
	Delete(ctx context.Context, id int64) error
	// BatchDelete 批量删除租户
	BatchDelete(ctx context.Context, ids []int64) error
	// GetByID 获取租户详情
	GetByID(ctx context.Context, id int64) (domain.Tenant, error)
	// ListBindsByUserIds 批量检索一组用户的入驻关联记录
	ListBindsByUserIds(ctx context.Context, userIds []int64) (map[int64]domain.Membership, error)
	// CheckUsersInTenant 批量判断一组用户是否已入驻指定租户，返回 map[userID]bool
	CheckUsersInTenant(ctx context.Context, userIds []int64) (map[int64]bool, error)
	// BatchInitPersonalTenant 批量为用户初始化个人空间
	BatchInitPersonalTenant(ctx context.Context, users []domain.User) error
	// ListMembers 获取租户下成员列表
	ListMembers(ctx context.Context, offset, limit int64, keyword string) ([]domain.User, int64, error)
	// AssignUser 分配用户到租户空间
	AssignUser(ctx context.Context, userID int64) error
	// BatchAssignTenants 批量分配租户空间给用户
	BatchAssignTenants(ctx context.Context, userIDs []int64, tenantIDs []int64) error
	// RemoveMember 从租户空间移除成员
	RemoveMember(ctx context.Context, userID int64) error
	// BatchRemoveMembers 批量从租户空间移除成员
	BatchRemoveMembers(ctx context.Context, userIDs []int64) error
	// BatchUnassignTenants 批量取消用户与租户的关联
	BatchUnassignTenants(ctx context.Context, userIDs []int64, tenantIDs []int64) error
	// UpdateLastActiveTenant 更新用户最近活跃租户记忆
	UpdateLastActiveTenant(ctx context.Context, uid, tid int64) error
}

type tenantService struct {
	repo     repository.ITenantRepository
	userRepo repository.IUserRepository
	roleSvc  role.IRoleService      // 注入角色服务：用于初始化系统固有角色
	enforcer *casbin.SyncedEnforcer // 直接操作引擎，打破循环依赖
	keySvc   ITenantKeyService      // 注入租户凭证服务
}

func NewTenantService(r repository.ITenantRepository, userRepo repository.IUserRepository, roleSvc role.IRoleService, enforcer *casbin.SyncedEnforcer, keySvc ITenantKeyService) ITenantService {
	return &tenantService{
		repo:     r,
		userRepo: userRepo,
		roleSvc:  roleSvc,
		enforcer: enforcer,
		keySvc:   keySvc,
	}
}

// CreateTenant 创建租户并为创建者授予管理权限。
func (s *tenantService) CreateTenant(ctx context.Context, name, code, username string, userID int64) (int64, error) {
	if domain.IsPersonalTenantCode(code) {
		return 0, errs.ErrReservedPersonalTenantCode
	}
	return s.createOwnedTenant(ctx, name, code, username, userID, "系统自动生成的默认密钥")
}

func (s *tenantService) InitPersonalTenant(ctx context.Context, userID int64, username string) (int64, error) {
	return s.createOwnedTenant(ctx, username+"的个人空间", domain.PersonalTenantCode(userID), username, userID, "个人空间默认密钥")
}

func (s *tenantService) createOwnedTenant(ctx context.Context, name, code, username string, userID int64, keyDescription string) (int64, error) {
	var tenantID int64
	err := s.userRepo.WithActiveUsers(ctx, []string{username}, func(ctx context.Context) error {
		var err error
		tenantID, err = s.repo.Create(ctx, domain.Tenant{Name: name, Code: code, Status: int(domain.StatusActive)})
		if err != nil {
			return fmt.Errorf("创建租户空间: %w", err)
		}
		if err = s.repo.CreateBind(ctxutil.WithTenantID(ctx, tenantID), userID); err != nil {
			return fmt.Errorf("建立空间所有者成员关系: %w", err)
		}
		if _, err = s.keySvc.GenerateKey(ctx, tenantID, keyDescription); err != nil {
			return fmt.Errorf("生成空间默认密钥: %w", err)
		}
		_, err = s.enforcer.AddGroupingPolicy(
			domain.UserSubject(username), domain.RoleSubject("admin"),
			ctxutil.ContextID(tenantID).String(), strconv.FormatInt(time.Now().UnixMilli(), 10),
		)
		if err != nil {
			return fmt.Errorf("授予空间所有者管理权限: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return tenantID, nil
}

func (s *tenantService) BatchInitPersonalTenant(ctx context.Context, users []domain.User) error {
	if len(users) == 0 {
		return nil
	}

	userIDs := lo.Map(users, func(u domain.User, _ int) int64 { return u.ID })
	membershipMap, err := s.ListBindsByUserIds(ctx, userIDs)
	if err != nil {
		return fmt.Errorf("查询已有空间成员关系: %w", err)
	}
	unbound := lo.Filter(userIDs, func(id int64, _ int) bool {
		_, ok := membershipMap[id]
		return !ok
	})
	if len(unbound) == 0 {
		return nil
	}
	accounts, err := s.userRepo.FindByIds(ctx, unbound)
	if err != nil {
		return fmt.Errorf("查询待初始化个人空间的账号: %w", err)
	}
	eligible := lo.Filter(accounts, func(u domain.User, _ int) bool { return !u.IsDisabled() })
	if len(eligible) == 0 {
		return nil
	}

	usernames := lo.Map(eligible, func(u domain.User, _ int) string { return u.Username })
	return s.userRepo.WithActiveUsers(ctx, usernames, func(ctx context.Context) error {
		// 获取账号锁后重新确认成员关系，避免并发初始化同一个空间。
		ids := lo.Map(eligible, func(u domain.User, _ int) int64 { return u.ID })
		current, err := s.ListBindsByUserIds(ctx, ids)
		if err != nil {
			return fmt.Errorf("复查空间成员关系: %w", err)
		}
		filteredUsers := lo.Filter(eligible, func(u domain.User, _ int) bool {
			_, ok := current[u.ID]
			return !ok
		})
		if len(filteredUsers) == 0 {
			return nil
		}

		// 2. 构造租户信息并批量创建
		tenants := lo.Map(filteredUsers, func(u domain.User, _ int) domain.Tenant {
			return domain.Tenant{
				Name:   u.Username + "的个人空间",
				Code:   domain.PersonalTenantCode(u.ID),
				Status: 1,
			}
		})

		savedTenants, err := s.repo.BatchCreate(ctx, tenants)
		if err != nil {
			return err
		}

		// 3. 构造 Membership 并批量插入
		memberships := lo.Map(filteredUsers, func(u domain.User, i int) domain.Membership {
			return domain.Membership{
				UserID:   u.ID,
				TenantID: savedTenants[i].ID,
			}
		})

		if err = s.repo.BatchCreateBinds(ctx, memberships); err != nil {
			return err
		}

		// 批量生成默认凭证。
		for _, st := range savedTenants {
			if _, err = s.keySvc.GenerateKey(ctx, st.ID, "个人空间默认密钥"); err != nil {
				return err
			}
		}
		// 最后写入 Casbin，减少数据库回滚留下独立授权的机会。
		rules := lo.Map(filteredUsers, func(u domain.User, i int) []string {
			return []string{
				domain.UserSubject(u.Username),
				domain.RoleSubject("admin"),
				ctxutil.ContextID(savedTenants[i].ID).String(),
			}
		})

		_, err = s.enforcer.AddGroupingPolicies(rules)
		if err != nil {
			return err
		}

		return nil
	})
}

func (s *tenantService) GetTenantsByUserId(ctx context.Context, userId int64) ([]domain.Tenant, error) {
	return s.repo.FindTenantsByUserId(ctx, userId)
}

func (s *tenantService) CheckUserTenantAccess(ctx context.Context, uid int64) (bool, error) {
	// 维持原状：契约存在即代表有权进入 (Context 入场券)
	_, err := s.repo.GetBind(ctx, uid)
	if err != nil {
		return false, nil
	}
	return true, nil
}

func (s *tenantService) UpdateLastActiveTenant(ctx context.Context, uid, tid int64) error {
	return s.userRepo.UpdateLastActiveTenantID(ctx, uid, tid)
}

func (s *tenantService) GetAttachedTenantsWithFilter(ctx context.Context, userId, tid, offset, limit int64, keyword string) ([]domain.Tenant, int64, error) {
	return s.repo.GetAttachedTenantsWithFilter(ctx, userId, tid, offset, limit, keyword)
}

func (s *tenantService) List(ctx context.Context, offset, limit int64, keyword string) ([]domain.Tenant, int64, error) {
	total, err := s.repo.Count(ctx, keyword)
	if err != nil {
		return nil, 0, err
	}
	ts, err := s.repo.FindAll(ctx, offset, limit, keyword)
	return ts, total, err
}

func (s *tenantService) ListByIDs(ctx context.Context, ids []int64) ([]domain.Tenant, error) {
	return s.repo.FindByIDs(ctx, ids)
}

func (s *tenantService) Update(ctx context.Context, t domain.Tenant) error {
	current, err := s.repo.FindById(ctx, t.ID)
	if err != nil {
		return fmt.Errorf("读取待更新租户: %w", err)
	}
	if current.Code != t.Code && (domain.IsPersonalTenantCode(current.Code) || domain.IsPersonalTenantCode(t.Code)) {
		return errs.ErrReservedPersonalTenantCode
	}
	return s.repo.Update(ctx, t)
}

func (s *tenantService) Delete(ctx context.Context, id int64) error {
	return s.repo.Delete(ctx, id)
}

func (s *tenantService) BatchDelete(ctx context.Context, ids []int64) error {
	return s.repo.BatchDelete(ctx, ids)
}

func (s *tenantService) GetByID(ctx context.Context, id int64) (domain.Tenant, error) {
	return s.repo.FindById(ctx, id)
}
func (s *tenantService) ListBindsByUserIds(ctx context.Context, userIds []int64) (map[int64]domain.Membership, error) {
	ms, err := s.repo.ListBindsByUserIds(ctx, userIds)
	if err != nil {
		return nil, err
	}

	res := make(map[int64]domain.Membership, len(ms))
	for _, m := range ms {
		res[m.UserID] = m
	}

	return res, nil
}

// CheckUsersInTenant 批量判断用户是否入驻指定租户。
// 为避免超管在系统空间下被租户插件豁免后拿到多租户记录导致判断错乱，
// 这里使用专门的按 (userIDs, tenantID) 精确查询接口。
func (s *tenantService) CheckUsersInTenant(ctx context.Context, userIds []int64) (map[int64]bool, error) {
	res := make(map[int64]bool, len(userIds))
	if len(userIds) == 0 {
		return res, nil
	}
	ms, err := s.repo.ListBindsByUsersAndTenant(ctx, userIds)
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		res[m.UserID] = true
	}
	return res, nil
}

func (s *tenantService) ListMembers(ctx context.Context, offset, limit int64, keyword string) ([]domain.User, int64, error) {
	var (
		users []domain.User
		total int64
	)
	eg, _ := errgroup.WithContext(ctx)

	// 1. 并发查询成员详情列表 (userRepo.Search 内部已通过 GORM 插件处理租户隔离)
	eg.Go(func() error {
		var err error
		users, err = s.userRepo.Search(ctx, keyword, offset, limit)
		return err
	})

	// 2. 并发查询成员总数
	eg.Go(func() error {
		var err error
		total, err = s.userRepo.CountSearch(ctx, keyword)
		return err
	})

	if err := eg.Wait(); err != nil {
		return nil, 0, err
	}

	return users, total, nil
}

func (s *tenantService) AssignUser(ctx context.Context, userID int64) error {
	return s.repo.CreateBind(ctx, userID)
}

func (s *tenantService) BatchAssignTenants(ctx context.Context, userIDs []int64, tenantIDs []int64) error {
	if len(tenantIDs) == 0 || len(userIDs) == 0 {
		return nil
	}

	memberships := lo.FlatMap(userIDs, func(uid int64, _ int) []domain.Membership {
		return lo.Map(tenantIDs, func(tid int64, _ int) domain.Membership {
			return domain.Membership{
				UserID:   uid,
				TenantID: tid,
			}
		})
	})

	return s.repo.BatchCreateBinds(ctx, memberships)
}

func (s *tenantService) RemoveMember(ctx context.Context, userID int64) error {
	return s.BatchRemoveMembers(ctx, []int64{userID})
}

func (s *tenantService) BatchRemoveMembers(ctx context.Context, userIDs []int64) error {
	if len(userIDs) == 0 {
		return nil
	}

	// 1. 获取用户信息列表（用于获取用户名）
	users, err := s.userRepo.FindByIds(ctx, userIDs)
	if err != nil {
		return err
	}

	// 防自锁：禁止将系统初始 admin 从根管理空间(ID:1)移除，使用 Username 判断防 ID 漂移
	tenantID := ctxutil.GetTenantID(ctx).Int64()
	if tenantID == ctxutil.SystemTenantID && lo.SomeBy(users, func(u domain.User) bool { return u.Username == "admin" }) {
		return errors.New("禁止将系统初始超级管理员(admin)从系统根管理空间中移除")
	}
	tidStr := ctxutil.ContextID(tenantID).String()

	// 2. 批量清理权限
	allRules, err := s.enforcer.GetFilteredGroupingPolicy(2, tidStr)
	if err != nil {
		return err
	}

	userMap := lo.SliceToMap(users, func(u domain.User) (string, struct{}) {
		return domain.UserSubject(u.Username), struct{}{}
	})

	toDelete := lo.Filter(allRules, func(rule []string, _ int) bool {
		_, ok := userMap[rule[0]]
		return ok
	})

	if len(toDelete) > 0 {
		if _, err = s.enforcer.RemoveGroupingPolicies(toDelete); err != nil {
			return err
		}
	}

	// 3. 批量移除成员记录
	return s.repo.BatchDeleteBinds(ctx, userIDs, []int64{tenantID})
}

func (s *tenantService) BatchUnassignTenants(ctx context.Context, userIDs []int64, tenantIDs []int64) error {
	if len(tenantIDs) == 0 || len(userIDs) == 0 {
		return nil
	}

	// 1. 获取用户信息
	users, err := s.userRepo.FindByIds(ctx, userIDs)
	if err != nil {
		return err
	}

	// 防自锁：禁止取消系统初始 admin 与根管理空间的关联
	if lo.Contains(tenantIDs, ctxutil.SystemTenantID) && lo.SomeBy(users, func(u domain.User) bool { return u.Username == "admin" }) {
		return errors.New("禁止取消系统初始超级管理员(admin)与系统根管理空间的关联")
	}

	// 2. 使用 lo.FlatMap 将 (用户 x 租户) 的操作对打平
	type unassignOp struct {
		user domain.User
		tid  int64
	}
	ops := lo.FlatMap(users, func(u domain.User, _ int) []unassignOp {
		return lo.Map(tenantIDs, func(tid int64, _ int) unassignOp {
			return unassignOp{user: u, tid: tid}
		})
	})

	// 3. 循环清理权限
	for _, op := range ops {
		tidStr := ctxutil.ContextID(op.tid).String()

		// 清理 Casbin 角色授权
		if _, err = s.enforcer.DeleteRolesForUser(domain.UserSubject(op.user.Username), tidStr); err != nil {
			return err
		}
	}

	// 4. 批量移除数据库记录 (单 SQL)
	return s.repo.BatchDeleteBinds(ctx, userIDs, tenantIDs)
}
