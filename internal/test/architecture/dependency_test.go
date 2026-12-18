package architecture

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 直接检查生产源码，避免测试夹具和 Mock 的依赖影响分层约束。
func TestLayerImports(t *testing.T) {
	const internal = "github.com/Duke1616/eiam/internal/"
	testCases := []struct {
		dir       string
		forbidden []string
	}{
		{"internal/domain", []string{"gorm.io", "github.com/redis/go-redis", "github.com/gin-gonic", "google.golang.org/grpc", internal + "web", internal + "repository"}},
		{"internal/service", []string{internal + "web", internal + "repository/dao"}},
		{"internal/web", []string{internal + "repository/dao"}},
		{"pkg/web/capability", []string{strings.TrimSuffix(internal, "/")}},
		{"pkg/pbac", []string{strings.TrimSuffix(internal, "/")}},
	}
	for _, tc := range testCases {
		t.Run(tc.dir, func(t *testing.T) {
			err := filepath.WalkDir(filepath.Join("../../..", tc.dir), func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() && d.Name() == "mocks" {
					return filepath.SkipDir
				}
				if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				for _, spec := range f.Imports {
					dep, err := strconv.Unquote(spec.Path.Value)
					if err != nil {
						return err
					}
					for _, prefix := range tc.forbidden {
						if dep == prefix || strings.HasPrefix(dep, prefix+"/") {
							t.Errorf("%s 禁止直接依赖 %s", path, dep)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
