package pbac

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPredicateComparison(t *testing.T) {
	const now = "2026-01-01T00:00:00Z"
	testCases := []struct {
		name          string
		op            Operator
		left, right   any
		want, wantErr bool
	}{
		{"忽略大小写", StringEqualsIgnoreCase, "Ops", "ops", true, false},
		{"子串匹配", StringContains, "ops-team", "team", true, false},
		{"集合中任一命中", ForAnyValueStringEquals, []string{"dev", "ops"}, "ops", true, false},
		{"集合中一项命中即不能全部排除", ForAllValuesStringNotEquals, []string{"dev", "ops"}, "ops", false, false},
		{"排除未命中", StringNotEquals, "dev", "ops", true, false},
		{"布尔文本", Bool, true, "true", true, false},
		{"非法布尔属性", Bool, "unknown", true, false, true},
		{"非法布尔目标", Bool, false, "unknown", false, true},
		{"数值类型转换", NumericEquals, "2.0", 2, true, false},
		{"严格小于不含边界", NumericLessThan, 2, 2, false, false},
		{"负数比较", NumericGreaterThan, 0, -1, true, false},
		{"非法数值属性", NumericEquals, "bad", 0, false, true},
		{"非法数值目标", NumericEquals, 0, "bad", false, true},
		{"不同时区同一时刻", DateLessThan, now, "2026-01-01T08:00:00+08:00", false, false},
		{"跨年比较", DateGreaterThan, now, "2025-12-31T23:59:59Z", true, false},
		{"非法时间属性", DateGreaterThan, "bad", now, false, true},
		{"非法时间目标", DateLessThan, now, "bad", false, true},
		{"IPv6等价地址", IpAddress, "2001:db8::1", "2001:db8::01", true, false},
		{"网段内地址", IpAddress, "192.0.2.1", "192.0.2.0/24", true, false},
		{"网段外地址", NotIpAddress, "192.0.2.1", "198.51.100.0/24", true, false},
		{"非法地址不能反向放行", NotIpAddress, "bad", "192.0.2.1", false, true},
		{"非法网段", IpAddress, "192.0.2.1", "192.0.2.0/33", false, true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := compare(tc.left, tc.op, []Operand{Literal(tc.right)})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestTrustedConditions(t *testing.T) {
	attrs := EvaluationContext{Principal: PrincipalAttributes{Username: "alice"}, Environment: EnvironmentAttributes{CurrentTime: time.Date(2026, 1, 1, 8, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))}}.Attributes()
	require.Equal(t, "2026-01-01T00:00:00Z", attrs[EnvironmentCurrentTime])
	predicate := func(key AttributeKey, op Operator, value string) Condition {
		return Condition{Predicate: &Predicate{Key: key, Operator: op, Values: []Operand{Literal(value)}}}
	}
	user := predicate(PrincipalUsername, StringEquals, "alice")
	other := predicate(PrincipalUsername, StringEquals, "bob")
	owner := predicate("ticket:owner", StringEquals, "alice")
	before := predicate(EnvironmentCurrentTime, DateLessThan, "2027-01-01T00:00:00Z")
	invalid := predicate(EnvironmentCurrentTime, DateLessThan, "invalid")
	testCases := []struct {
		name          string
		expr          *Condition
		want, wantErr bool
	}{
		{"未配置条件", nil, true, false},
		{"时间与用户均匹配", &Condition{All: []Condition{before, user}}, true, false},
		{"任意条件匹配", AnyOf([]*Condition{nil, &user, &before}), true, false},
		{"即使首项匹配也拒绝非法业务字段", AnyOf([]*Condition{&user, &owner}), false, true},
		{"交集中有一项不匹配", &Condition{All: []Condition{other, before}}, false, false},
		{"并集均不匹配", &Condition{Any: []Condition{other, other}}, false, false},
		{"子条件解析错误终止求值", &Condition{All: []Condition{user, invalid}}, false, true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := EvaluateCondition(tc.expr, attrs)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestScopeReferenceResolution(t *testing.T) {
	owner := func(value Operand) Condition {
		return Condition{Predicate: &Predicate{Key: "ticket:owner", Operator: StringEquals, Values: []Operand{value}}}
	}
	original := owner(Ref(PrincipalUsername))
	resolved := owner(Literal("alice"))
	team := owner(Literal("team"))
	testCases := []struct {
		name    string
		scope   Condition
		want    *Condition
		wantErr bool
	}{
		{"保留业务交集", Condition{All: []Condition{original, team}}, &Condition{All: []Condition{resolved, team}}, false},
		{"保留业务并集", Condition{Any: []Condition{original, team}}, &Condition{Any: []Condition{resolved, team}}, false},
		{"缺少时间属性时拒绝", owner(Ref(EnvironmentCurrentTime)), nil, false},
		{"拒绝业务字段互相引用", owner(Ref("ticket:admin")), nil, true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PartialEvaluateAccessScope(&tc.scope, map[AttributeKey]any{PrincipalUsername: "alice"})
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, got.Residual())
			require.Equal(t, tc.want == nil, got.IsFalse())
			require.Equal(t, owner(Ref(PrincipalUsername)), original)
		})
	}
}

func TestConditionLimits(t *testing.T) {
	leaf := func(values ...Operand) Condition {
		return Condition{Predicate: &Predicate{Key: PrincipalUsername, Operator: StringEquals, Values: values}}
	}
	deep := leaf(Literal("alice"))
	for range maxConditionDepth - 1 {
		deep = Condition{Any: []Condition{deep}}
	}
	wide := make([]Condition, maxConditionPredicates)
	for i := range wide {
		wide[i] = leaf(Literal("alice"))
	}
	values := make([]Operand, maxPredicateValues)
	for i := range values {
		values[i] = Literal(i)
	}
	testCases := []struct {
		name  string
		node  Condition
		valid bool
	}{
		{"深度上限", deep, true},
		{"超过深度", Condition{All: []Condition{deep}}, false},
		{"谓词数上限", Condition{All: wide}, true},
		{"超过谓词数", Condition{Any: append(wide, wide[0])}, false},
		{"属性值数上限", leaf(values...), true},
		{"超过属性值数", leaf(append(values, Literal(0))...), false},
		{"缺少值", leaf(), false},
		{"未知来源", leaf(Operand{Type: "unknown"}), false},
		{"空引用", leaf(Ref(" ")), false},
		{"非字符串引用", leaf(Operand{Type: OperandRef, Value: 1}), false},
		{"反序列化后的字符串引用", leaf(Operand{Type: OperandRef, Value: string(PrincipalUsername)}), true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCondition(&tc.node)
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
