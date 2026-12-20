package gormx

import (
	"errors"
	"testing"

	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func ownerScope(value pbac.Operand) *pbac.AccessScope {
	return &pbac.AccessScope{Predicate: &pbac.Predicate{Key: "row:owner", Operator: pbac.StringEquals, Values: []pbac.Operand{value}}}
}

func TestApply(t *testing.T) {
	db, err := gorm.Open(mysql.New(mysql.Config{SkipInitializeWithVersion: true}), &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	require.NoError(t, err)
	profile := Profile{Name: "rows", CompilePredicate: func(p *pbac.Predicate) (Expression, error) {
		args, err := LiteralStrings(p.Values)
		return Expression{SQL: "owner = ?", Args: args}, err
	}}
	alice, bob, blocked := ownerScope(pbac.Literal("alice")), ownerScope(pbac.Literal("bob")), ownerScope(pbac.Literal("blocked"))
	either := pbac.AccessScope{Any: []pbac.AccessScope{*alice, *bob}}
	nested := &pbac.AccessScope{All: []pbac.AccessScope{either, *alice}}
	testCases := []struct {
		name        string
		allow, deny *pbac.AccessScope
		where       string
		args        []any
	}{
		{name: "全量授权不影响原有过滤"},
		{name: "仅排除", deny: blocked, where: "NOT (owner = ?)", args: []any{"blocked"}},
		{name: "嵌套范围先求交并再排除", allow: nested, deny: blocked, where: "((((owner = ?) OR (owner = ?)) AND (owner = ?)) AND NOT (owner = ?))", args: []any{"alice", "bob", "alice", "blocked"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := pbac.WithDecision(t.Context(), pbac.Decision{Allowed: true, FilterProfile: profile.Name, AllowAccessScope: tc.allow, DenyAccessScope: tc.deny})
			query, err := Apply(ctx, db.Table("tickets").Where("tenant_id = ?", 7), profile)
			require.NoError(t, err)
			stmt := query.Find(&[]map[string]any{}).Statement
			want := "SELECT * FROM `tickets` WHERE tenant_id = ?"
			if tc.where != "" {
				want += " AND " + tc.where
			}
			require.Equal(t, want, stmt.SQL.String())
			require.Equal(t, append([]any{7}, tc.args...), stmt.Vars)
		})
	}
}

func TestApplyRejectsIncompleteDecision(t *testing.T) {
	profile := Profile{Name: "rows", CompilePredicate: func(p *pbac.Predicate) (Expression, error) {
		_, err := LiteralStrings(p.Values)
		return Expression{}, err
	}}
	allowed := func(a, d *pbac.AccessScope) *pbac.Decision {
		return &pbac.Decision{Allowed: true, FilterProfile: profile.Name, AllowAccessScope: a, DenyAccessScope: d}
	}
	bad := &pbac.AccessScope{}
	unresolved := ownerScope(pbac.Ref(pbac.PrincipalUsername))
	testCases := []struct {
		name     string
		decision *pbac.Decision
		profile  Profile
		want     string
	}{
		{"缺少决策", nil, profile, ErrDecisionMissing.Error()},
		{"拒绝访问", &pbac.Decision{}, profile, "denied"},
		{"缺少编译器", allowed(nil, nil), Profile{}, "invalid PBAC"},
		{"无效允许范围", allowed(bad, nil), profile, "invalid allow"},
		{"无效拒绝范围", allowed(nil, bad), profile, "invalid deny"},
		{"未解析的引用", allowed(unresolved, nil), profile, "unresolved"},
		{"拒绝范围的值为空", allowed(nil, ownerScope(pbac.Literal(""))), profile, "non-empty"},
		{"子条件返回空 SQL", allowed(&pbac.AccessScope{All: []pbac.AccessScope{*ownerScope(pbac.Literal("alice"))}}, nil), profile, "empty predicate"},
		{"编译器返回错误", allowed(nil, ownerScope(pbac.Literal("alice"))), Profile{Name: "rows", CompilePredicate: func(*pbac.Predicate) (Expression, error) { return Expression{}, errors.New("字段未登记") }}, "字段未登记"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.decision != nil {
				ctx = pbac.WithDecision(ctx, *tc.decision)
			}
			query, err := Apply(ctx, &gorm.DB{}, tc.profile)
			require.ErrorContains(t, err, tc.want)
			require.Nil(t, query)
		})
	}
}
