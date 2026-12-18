package permission

import (
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
)

func TestFilterByServices(t *testing.T) {
	svcMap := map[string]domain.Service{
		"iam":       {Code: "iam", Category: domain.ServiceCategoryPlatform},
		"headscale": {Code: "headscale", Category: domain.ServiceCategoryExternal},
	}

	testCases := []struct {
		name  string
		perms []domain.Permission
		want  []string
	}{
		{
			name: "保留已登记服务的权限点",
			perms: []domain.Permission{
				{Code: "iam:user:view", Service: "iam"},
				{Code: "headscale:node:view", Service: "headscale"},
			},
			want: []string{"iam:user:view", "headscale:node:view"},
		},
		{
			name:  "剔除未登记服务的权限点",
			perms: []domain.Permission{{Code: "crm:customer:view", Service: "crm"}},
			want:  []string{},
		},
		{
			name:  "剔除服务字段为空的权限点",
			perms: []domain.Permission{{Code: "orphan:perm"}},
			want:  []string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := filterByServices(tc.perms, svcMap)
			assert.Equal(t, tc.want, lo.Map(got, func(p domain.Permission, _ int) string { return p.Code }))
		})
	}
}
