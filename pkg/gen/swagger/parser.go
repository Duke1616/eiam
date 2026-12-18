package swagger

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

var validHTTPMethods = []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

// Endpoint 记录 AST 静态提取出的单一 HTTP 端点契约
type Endpoint struct {
	Method      string // HTTP 方法 (GET, POST 等)
	Path        string // 完整 URL 路径 (/api/role/create)
	Summary     string // 接口业务摘要 (创建角色)
	Tag         string // 分组标签 (角色管理)
	ReqType     string // 入参结构体类型名 (CreateRoleRequest)
	Description string // 权限标识或附加说明
}

// Parser AST 静态语法树分析器
type Parser struct {
	fset *token.FileSet
}

func NewParser() *Parser {
	return &Parser{fset: token.NewFileSet()}
}

// ParseDir 递归扫描目录，一次性返回提取的所有端点与请求模型
func (p *Parser) ParseDir(dir string) ([]Endpoint, map[string]*StructDef, error) {
	var endpoints []Endpoint
	structs := make(map[string]*StructDef)

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		file, err := parser.ParseFile(p.fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}

		// 1. 扫描当前文件中的结构体定义
		for name, def := range extractStructs(file) {
			structs[name] = def
		}

		// 2. 扫描当前文件中的路由声明
		endpoints = append(endpoints, p.parseFile(file)...)
		return nil
	})

	return endpoints, structs, err
}

func (p *Parser) parseFile(file *ast.File) []Endpoint {
	var endpoints []Endpoint
	defaultTag := extractDefaultGroupTag(file)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}

		// 提取该函数体内的路由前缀映射 (如 g := server.Group("/api/role"))
		groupVars := make(map[string]string)
		definitions := make(map[string]ast.Expr)

		for _, stmt := range fn.Body.List {
			switch s := stmt.(type) {
			case *ast.AssignStmt:
				if len(s.Lhs) == 1 && len(s.Rhs) == 1 {
					if id, ok := s.Lhs[0].(*ast.Ident); ok {
						definitions[id.Name] = s.Rhs[0]
					}
				}
				if ident, prefix, ok := parseGroupAssignment(s, groupVars); ok {
					groupVars[ident] = prefix
				}
			case *ast.ExprStmt:
				if ep, ok := parseRouteStatement(s, groupVars, definitions, defaultTag); ok {
					endpoints = append(endpoints, ep)
				}
			}
		}
	}

	return endpoints
}

func parseGroupAssignment(assign *ast.AssignStmt, groupVars map[string]string) (string, string, bool) {
	if len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return "", "", false
	}
	ident, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return "", "", false
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return "", "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}

	switch sel.Sel.Name {
	case "Group", "PrivateGroup":
		if len(call.Args) == 0 {
			return "", "", false
		}
		prefix := extractString(call.Args[0])
		if parent, ok := sel.X.(*ast.Ident); ok {
			if parentPrefix := groupVars[parent.Name]; parentPrefix != "" {
				prefix = cleanPath(parentPrefix + prefix)
			}
		}
		return ident.Name, prefix, prefix != ""
	case "Sub", "Module", "For":
		if parent, ok := sel.X.(*ast.Ident); ok {
			if parentPrefix := groupVars[parent.Name]; parentPrefix != "" {
				return ident.Name, parentPrefix, true
			}
		}
	}
	return "", "", false
}

func parseRouteStatement(stmt *ast.ExprStmt, groupVars map[string]string, definitions map[string]ast.Expr, defaultTag string) (Endpoint, bool) {
	curr, ok := stmt.X.(*ast.CallExpr)
	if !ok {
		return Endpoint{}, false
	}

	// 沿链式后缀 (.Needs/.Scope/.Name 等) 向下定位实际的 HTTP 方法调用
	var apiNameOverride string
	var call *ast.CallExpr
	var sel *ast.SelectorExpr
	for curr != nil {
		s, isSel := curr.Fun.(*ast.SelectorExpr)
		if !isSel {
			break
		}
		method := strings.ToUpper(s.Sel.Name)
		if slices.Contains(validHTTPMethods, method) {
			call = curr
			sel = s
			break
		}
		if s.Sel.Name == "Name" && len(curr.Args) == 1 && apiNameOverride == "" {
			apiNameOverride = extractString(curr.Args[0])
		}
		next, ok := s.X.(*ast.CallExpr)
		if !ok {
			break
		}
		curr = next
	}

	if call == nil || sel == nil || len(call.Args) < 2 {
		return Endpoint{}, false
	}

	method := strings.ToUpper(sel.Sel.Name)
	receiverName := resolveReceiverIdent(sel.X)
	if receiverName == "" {
		return Endpoint{}, false
	}

	subPath := extractString(call.Args[0])
	basePath := groupVars[receiverName]
	fullPath := cleanPath(basePath + subPath)

	// 带路由选项的 Define 声明也可能有四个参数，必须先识别能力再兼容旧签名。
	if len(call.Args) >= 3 {
		definition := call.Args[1]
		if id, ok := definition.(*ast.Ident); ok && definitions[id.Name] != nil {
			definition = definitions[id.Name]
		}
		ep := parseEndpointChain(definition, method, fullPath, defaultTag)
		if ep.Description != "" {
			ep.ReqType = extractReqType(call.Args[2])
			for _, arg := range call.Args[3:] {
				opt, ok := arg.(*ast.CallExpr)
				if !ok || len(opt.Args) != 1 {
					continue
				}
				if name, ok := opt.Fun.(*ast.SelectorExpr); ok && name.Sel.Name == "WithName" {
					ep.Summary = extractString(opt.Args[0])
				}
			}
			return ep, ep.Path != ""
		}
	}

	if len(call.Args) == 4 {
		code := extractString(call.Args[1])
		summary := extractString(call.Args[2])
		if apiNameOverride != "" {
			summary = apiNameOverride
		}
		ep := Endpoint{
			Method:  method,
			Path:    fullPath,
			Tag:     defaultTag,
			Summary: summary,
			ReqType: extractReqType(call.Args[3]),
		}
		if code != "" {
			ep.Description = fmt.Sprintf("权限标识: %s", code)
		}
		return ep, ep.Path != ""
	}

	if len(call.Args) == 3 {
		if binding, ok := call.Args[2].(*ast.CallExpr); ok {
			if selector, ok := binding.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Route" {
				ep := parseEndpointChain(binding, method, fullPath, defaultTag)
				ep.ReqType = extractReqType(call.Args[1])
				return ep, ep.Path != ""
			}
		}
	}
	ep := parseEndpointChain(call.Args[1], method, fullPath, defaultTag)
	return ep, ep.Path != ""
}

func resolveReceiverIdent(expr ast.Expr) string {
	for expr != nil {
		switch v := expr.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.CallExpr:
			sel, ok := v.Fun.(*ast.SelectorExpr)
			if !ok {
				return ""
			}
			expr = sel.X
		default:
			return ""
		}
	}
	return ""
}

func parseEndpointChain(expr ast.Expr, method, path, defaultTag string) Endpoint {
	ep := Endpoint{
		Method: method,
		Path:   path,
		Tag:    defaultTag,
	}

	curr, ok := expr.(*ast.CallExpr)
	for ok && curr != nil {
		sel, isSel := curr.Fun.(*ast.SelectorExpr)
		if !isSel {
			break
		}

		switch sel.Sel.Name {
		case "Define", "Capability":
			if len(curr.Args) >= 1 {
				ep.Summary = extractString(curr.Args[0])
			}
			if len(curr.Args) >= 2 {
				ep.Description = fmt.Sprintf("权限标识: %s", extractString(curr.Args[1]))
			}
		case "Bind", "Handle":
			if len(curr.Args) > 0 {
				ep.ReqType = extractReqType(curr.Args[0])
			}
		case "Sub":
			if len(curr.Args) >= 2 {
				if subGroup := extractString(curr.Args[1]); subGroup != "" {
					ep.Tag = subGroup
				}
			}
		}

		curr, ok = sel.X.(*ast.CallExpr)
	}

	if ep.Summary == "" {
		ep.Summary = filepath.Base(path)
	}

	return ep
}

func extractStructs(file *ast.File) map[string]*StructDef {
	defs := make(map[string]*StructDef)

	for _, decl := range file.Decls {
		genDecl, ok := decl.(*ast.GenDecl)
		if !ok || genDecl.Tok != token.TYPE {
			continue
		}

		for _, spec := range genDecl.Specs {
			typeSpec, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}

			structType, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				continue
			}

			def := &StructDef{Name: typeSpec.Name.Name}
			for _, field := range structType.Fields.List {
				tagStr := ""
				if field.Tag != nil {
					tagStr = field.Tag.Value
				}

				jsonName, required := parseFieldTags(tagStr)
				if jsonName == "-" {
					continue
				}

				fieldName := jsonName
				if fieldName == "" && len(field.Names) > 0 {
					fieldName = toLowerCamel(field.Names[0].Name)
				}
				if fieldName == "" {
					continue
				}

				def.Fields = append(def.Fields, StructField{
					Name:     fieldName,
					Type:     typeExprToString(field.Type),
					Required: required,
					Doc:      extractFieldDoc(field),
				})
			}

			defs[def.Name] = def
		}
	}

	return defs
}

func parseFieldTags(tagLiteral string) (jsonName string, required bool) {
	if tagLiteral == "" {
		return "", false
	}
	s, err := strconv.Unquote(tagLiteral)
	if err != nil {
		s = tagLiteral
	}

	tag := reflect.StructTag(s)
	jsonVal := tag.Get("json")
	if jsonVal != "" {
		parts := strings.Split(jsonVal, ",")
		jsonName = strings.TrimSpace(parts[0])
	}

	bindingVal := tag.Get("binding")
	required = strings.Contains(bindingVal, "required")
	return jsonName, required
}

func extractFieldDoc(field *ast.Field) string {
	if field.Doc != nil && len(field.Doc.List) > 0 {
		return strings.TrimSpace(strings.TrimPrefix(field.Doc.List[0].Text, "//"))
	}
	if field.Comment != nil && len(field.Comment.List) > 0 {
		return strings.TrimSpace(strings.TrimPrefix(field.Comment.List[0].Text, "//"))
	}
	return ""
}

func typeExprToString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.ArrayType:
		return "[]" + typeExprToString(e.Elt)
	case *ast.SelectorExpr:
		return typeExprToString(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return typeExprToString(e.X)
	}
	return "any"
}

func toLowerCamel(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

func extractDefaultGroupTag(file *ast.File) string {
	var tag string
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "NewRegistry" && len(call.Args) >= 3 {
			tag = extractString(call.Args[2])
			return false
		}
		return true
	})
	if tag == "" {
		tag = file.Name.Name
	}
	return tag
}

func extractReqType(expr ast.Expr) string {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return ""
	}
	if indexExpr, ok := call.Fun.(*ast.IndexExpr); ok {
		if ident, ok := indexExpr.Index.(*ast.Ident); ok {
			return ident.Name
		}
	}
	return ""
}

func extractString(expr ast.Expr) string {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		s, err := strconv.Unquote(lit.Value)
		if err == nil {
			return s
		}
	}
	return ""
}

func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ReplaceAll(p, "//", "/")
}
