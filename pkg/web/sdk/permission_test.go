package sdk

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/pbac"
	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizeWithRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	requests := make(chan checkPolicyReq, 3)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req checkPolicyReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		requests <- req
		_ = json.NewEncoder(w).Encode(apiResult[authorizeResult]{Data: authorizeResult{
			Decision: pbac.Decision{Allowed: true},
			Identity: &checkLoginResp{Uid: "1", TenantID: "1", Username: "alice"},
		}})
	}))
	defer remote.Close()
	client := NewSDKWithURL(remote.URL)
	defer client.Close()
	engine := gin.New()
	handler := func(ctx *gin.Context) { ctx.Status(http.StatusNoContent) }
	reg := capability.NewRegistry("task", "manager", "任务管理")
	routes := client.MountRoutes(engine, func(r *Routes) {
		r.Private(reg, "/tasks").GET("/:id", reg.Define("任务详情", "get"), handler)
	})
	engine.GET("/undeclared", client.AuthorizeWithRoutes(routes), handler)

	testCases := []struct {
		path   string
		status int
	}{
		{"/tasks/42", http.StatusNoContent},
		{"/undeclared", http.StatusForbidden},
		{"/missing", http.StatusNotFound},
	}
	for _, tc := range testCases {
		t.Run(tc.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, tc.status, response.Code)
		})
	}
	require.Len(t, requests, 1)
	assert.Equal(t, checkPolicyReq{Service: "task", Method: http.MethodGet, Path: "/tasks/:id", IncludeIdentity: true}, <-requests)
}

func TestResolvePolicyPath(t *testing.T) {
	testCases := []struct {
		name     string
		prefix   string
		input    string
		expected string
	}{
		{
			name:     "带有正常前缀与子路径",
			prefix:   "/api/plugin-runtime/builtin.ssh",
			input:    "/sftp/delete",
			expected: "/api/plugin-runtime/builtin.ssh/sftp/delete",
		},
		{
			name:     "带有前缀且访问根路径",
			prefix:   "/api/plugin-runtime/builtin.ssh",
			input:    "/",
			expected: "/api/plugin-runtime/builtin.ssh",
		},
		{
			name:     "无前缀正常访问",
			prefix:   "",
			input:    "/sftp/delete",
			expected: "/sftp/delete",
		},
		{
			name:     "前缀带有首尾多余斜杠格式化",
			prefix:   "//custom/prefix///",
			input:    "users/list",
			expected: "/custom/prefix/users/list",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSDKWithURL("http://127.0.0.1:9000", WithTimeout(2*time.Second), WithPathPrefix(tc.prefix))
			assert.Equal(t, tc.expected, s.resolvePolicyPath(tc.input))
		})
	}
}

func TestCheckPolicyInjectsVerifiedDecision(t *testing.T) {
	gin.SetMode(gin.TestMode)

	decision := pbac.Decision{
		Allowed:       true,
		FilterProfile: "rows",
		AllowAccessScope: &pbac.AccessScope{Predicate: &pbac.Predicate{
			Key:      "row:owner",
			Operator: pbac.StringEquals,
			Values:   []pbac.Operand{pbac.Literal("alice")},
		}},
	}
	authorizationServer := newAuthorizationServer(t, decision)
	defer authorizationServer.Close()

	var received pbac.Decision
	registry := capability.NewRegistry("sdk-test", "row", "SDK test")
	engine := gin.New()
	NewSDKWithURL(authorizationServer.URL).MountRoutes(engine, func(r *Routes) {
		r.Private(registry).GET("/rows",
			registry.Define("List rows", "list").AccessScope("rows"),
			func(ctx *gin.Context) {
				received, _ = pbac.DecisionFromContext(ctx.Request.Context())
				ctx.Status(http.StatusNoContent)
			},
		)
	})

	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/rows", nil))

	assert.Equal(t, http.StatusNoContent, response.Code)
	assert.True(t, received.Allowed)
	assert.Equal(t, pbac.FilterProfile("rows"), received.FilterProfile)
	assert.NotNil(t, received.AllowAccessScope)
}

func TestCheckPolicyRejections(t *testing.T) {
	gin.SetMode(gin.TestMode)

	testCases := []struct {
		name             string
		decision         pbac.Decision
		handlerProfile   pbac.FilterProfile
		expectedCode     int
		expectedBizCode  int
		expectedMsgMatch string
	}{
		{
			name: "显式拒绝返回 403001 及明确原因",
			decision: pbac.Decision{
				Allowed: false,
				Reason:  "用户缺少操作权限",
			},
			handlerProfile:   "rows",
			expectedCode:     http.StatusForbidden,
			expectedBizCode:  403001,
			expectedMsgMatch: "用户缺少操作权限",
		},
		{
			name: "数据范围画像不匹配返回 403002",
			decision: pbac.Decision{
				Allowed:       true,
				FilterProfile: "other_rows",
			},
			handlerProfile:   "rows",
			expectedCode:     http.StatusForbidden,
			expectedBizCode:  403002,
			expectedMsgMatch: "数据范围约束配置不匹配",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			authorizationServer := newAuthorizationServer(t, tc.decision)
			defer authorizationServer.Close()

			called := false
			registry := capability.NewRegistry("sdk-test", "row", "SDK test")
			engine := gin.New()
			NewSDKWithURL(authorizationServer.URL).MountRoutes(engine, func(r *Routes) {
				r.Private(registry).GET("/rows",
					registry.Define("List rows", "list").AccessScope(tc.handlerProfile),
					func(ctx *gin.Context) {
						called = true
						ctx.Status(http.StatusNoContent)
					},
				)
			})

			response := httptest.NewRecorder()
			engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/rows", nil))

			assert.Equal(t, tc.expectedCode, response.Code)
			assert.False(t, called, "被拒绝后业务 Handler 绝对不能被执行")

			var res ginx.Result
			err := json.Unmarshal(response.Body.Bytes(), &res)
			require.NoError(t, err)
			assert.Equal(t, tc.expectedBizCode, res.Code)
			assert.Equal(t, tc.expectedMsgMatch, res.Msg)
		})
	}
}

func TestStandardHeadersForwarded(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var receivedHeaders http.Header
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.Header().Set("Set-Cookie", "session=renewed; HttpOnly")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(apiResult[authorizeResult]{
			Data: authorizeResult{
				Decision: pbac.Decision{Allowed: true},
				Identity: &checkLoginResp{Uid: "1", TenantID: "1", Username: "alice"},
			},
		})
	}))
	defer authServer.Close()

	registry := capability.NewRegistry("sdk-test", "row", "SDK test")
	engine := gin.New()
	NewSDKWithURL(authServer.URL).MountRoutes(engine, func(r *Routes) {
		r.Private(registry).GET("/rows", registry.Define("List rows", "list"), func(ctx *gin.Context) {
			ctx.Status(http.StatusOK)
		})
	})

	req := httptest.NewRequest(http.MethodGet, "/rows", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Cookie", "session=test-cookie")
	req.Header.Set("X-Request-Id", "req-123456")
	req.Header.Set("X-Malicious-Header", "injected-value")

	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, "session=renewed; HttpOnly", resp.Header().Get("Set-Cookie"))
	assert.Equal(t, "Bearer test-token", receivedHeaders.Get("Authorization"))
	assert.Equal(t, "session=test-cookie", receivedHeaders.Get("Cookie"))
	assert.Equal(t, "req-123456", receivedHeaders.Get("X-Request-Id"))
	assert.Empty(t, receivedHeaders.Get("X-Malicious-Header"), "未授权的自定义请求头绝对不允许透传")
}

func newAuthorizationServer(t *testing.T, decision pbac.Decision) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/permission/check_policy" {
			t.Errorf("unexpected authorization path: %s", request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		resp := apiResult[authorizeResult]{
			Data: authorizeResult{
				Decision: decision,
				Identity: &checkLoginResp{Uid: "1", TenantID: "1", Username: "alice"},
			},
		}
		if err := json.NewEncoder(writer).Encode(resp); err != nil {
			t.Errorf("encode authorization response: %v", err)
		}
	}))
}

func TestMountRoutes(t *testing.T) {
	identity := &checkLoginResp{Uid: "42", TenantID: "7", Username: "alice"}
	testCases := []struct {
		name       string
		path       string
		remote     string
		remoteCode int
		result     authorizeResult
		want       int
	}{
		{name: "公开路由无远程请求", path: "/public", want: http.StatusNoContent},
		{name: "仅登录态", path: "/login-only", remote: "/api/permission/check_login", want: http.StatusNoContent},
		{name: "单次鉴权并注入上下文", path: "/tasks/2", remote: "/api/permission/check_policy", result: authorizeResult{Decision: pbac.Decision{Allowed: true}, Identity: identity}, want: http.StatusNoContent},
		{name: "旧服务缺少身份时拒绝", path: "/tasks/2", remote: "/api/permission/check_policy", result: authorizeResult{Decision: pbac.Decision{Allowed: true}}, want: http.StatusBadGateway},
		{name: "无效凭据", path: "/tasks/2", remote: "/api/permission/check_policy", remoteCode: http.StatusUnauthorized, want: http.StatusUnauthorized},
		{name: "无操作权限", path: "/tasks/2", remote: "/api/permission/check_policy", want: http.StatusForbidden},
		{name: "没有能力绑定", path: "/unbound", want: http.StatusForbidden},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 3)
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls <- req.URL.Path
				if req.URL.Path == "/api/permission/check_login" {
					_ = json.NewEncoder(w).Encode(apiResult[checkLoginResp]{Data: *identity})
					return
				}
				var body checkPolicyReq
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || !body.IncludeIdentity ||
					body.Path != "/tasks/:id" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if tc.remoteCode != 0 {
					w.WriteHeader(tc.remoteCode)
					return
				}
				_ = json.NewEncoder(w).Encode(apiResult[authorizeResult]{Data: tc.result})
			}))
			defer remote.Close()
			client := NewSDKWithURL(remote.URL)
			defer client.Close()
			engine := gin.New()
			handler := func(c *gin.Context) { c.Status(http.StatusNoContent) }
			reg := capability.NewRegistry("task", "manager", "任务管理")
			registry := client.MountRoutes(engine, func(routes *Routes) {
				routes.Public().GET("/public", handler)
				routes.Identity().GET("/login-only", handler)
				authorized := routes.Authorized().Group("/tasks", func(c *gin.Context) {
					ctx := c.Request.Context()
					assert.EqualValues(t, 42, ctxutil.GetUserID(ctx).Int64())
					assert.EqualValues(t, 7, ctxutil.GetTenantID(ctx).Int64())
					assert.EqualValues(t, 7, ctxutil.GetOriginTenantID(ctx).Int64())
					assert.Equal(t, "alice", ctxutil.GetUsername(ctx))
					decision, ok := pbac.DecisionFromContext(ctx)
					assert.True(t, ok && decision.Allowed)
					c.Next()
				})
				authorized.GET("/:id", handler, reg.Define("任务详情", "get").Route())
			})
			// 资产同步直接消费 MountRoutes 返回的封存注册表。
			assets := capability.NewCollector().Collect(capability.WithRouteRegistry(registry)).APIs
			require.Len(t, assets, 1)
			info, ok := registry.Lookup(http.MethodGet, "/tasks/:id")
			require.True(t, ok)
			assert.Equal(t, "task:manager:get", info.Code)
			engine.GET("/unbound", client.AuthorizeWithRoutes(registry), handler)

			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, tc.path, nil))
			require.Equal(t, tc.want, resp.Code)
			if tc.remote == "" {
				require.Empty(t, calls)
			} else {
				require.Len(t, calls, 1)
				assert.Equal(t, tc.remote, <-calls)
			}
		})
	}
}

func TestMountRoutesAuthorizedWith(t *testing.T) {
	testCases := []struct {
		name       string
		reject     bool
		wantStatus int
		wantCalls  int
	}{
		{name: "本地认证补齐凭据后只调用一次 EIAM", wantStatus: http.StatusNoContent, wantCalls: 1},
		{name: "本地认证拒绝后不请求 EIAM", reject: true, wantStatus: http.StatusUnauthorized},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 2)
			remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls <- req.URL.Path
				if req.Header.Get("Authorization") != "Bearer upstream-token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(apiResult[authorizeResult]{Data: authorizeResult{
					Decision: pbac.Decision{Allowed: true},
					Identity: &checkLoginResp{Uid: "8", TenantID: "3", Username: "alice"},
				}})
			}))
			defer remote.Close()
			client := NewSDKWithURL(remote.URL)
			defer client.Close()

			engine := gin.New()
			reg := capability.NewRegistry("task", "manager", "任务管理")
			registry := client.MountRoutes(engine, func(routes *Routes) {
				task := routes.AuthorizedWith(func(c *gin.Context) {
					if tc.reject {
						c.AbortWithStatus(http.StatusUnauthorized)
						return
					}
					c.Request.Header.Set("Authorization", "Bearer upstream-token")
					c.Next()
				}).Group("/tasks")
				task.GET("/:id", func(c *gin.Context) {
					assert.EqualValues(t, 8, ctxutil.GetUserID(c.Request.Context()).Int64())
					c.Status(http.StatusNoContent)
				}, reg.Define("任务详情", "get").Route())
			})

			assets := capability.NewCollector().Collect(capability.WithRouteRegistry(registry)).APIs
			require.Len(t, assets, 1)
			recorder := httptest.NewRecorder()
			engine.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/tasks/1", nil))
			require.Equal(t, tc.wantStatus, recorder.Code)
			require.Len(t, calls, tc.wantCalls)
			if tc.wantCalls > 0 {
				require.Equal(t, "/api/permission/check_policy", <-calls)
			}
		})
	}
}
