package sdk

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSDK_AuditBatchAcknowledgement(t *testing.T) {
	testCases := []struct {
		name        string
		status      int
		body        string
		wantDropped uint64
	}{
		{
			name:   "兼容旧版成功回执",
			status: http.StatusOK,
			body:   `{"code":0}`,
		},
		{
			name:   "全部入队不计损失",
			status: http.StatusOK,
			body:   `{"code":0,"data":{"received":2,"accepted":2,"failed":0}}`,
		},
		{
			name:        "部分写入只统计失败数量",
			status:      http.StatusOK,
			body:        `{"code":4011203,"data":{"received":2,"accepted":1,"failed":1}}`,
			wantDropped: 1,
		},
		{
			name:        "业务拒绝整批计入损失",
			status:      http.StatusOK,
			body:        `{"code":4011203}`,
			wantDropped: 2,
		},
		{
			name:        "接收数量与提交数量不符",
			status:      http.StatusOK,
			body:        `{"code":0,"data":{"received":3,"accepted":2,"failed":1}}`,
			wantDropped: 2,
		},
		{
			name:        "成功数与失败数之和不匹配",
			status:      http.StatusOK,
			body:        `{"code":0,"data":{"received":2,"accepted":2,"failed":1}}`,
			wantDropped: 2,
		},
		{
			name:        "无法解析回执",
			status:      http.StatusOK,
			body:        `{"code":`,
			wantDropped: 2,
		},
		{
			name:        "上游不可用时忽略响应体中的成功码",
			status:      http.StatusServiceUnavailable,
			body:        `{"code":0}`,
			wantDropped: 2,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/audit/batch" {
					t.Errorf("意外的审计请求 %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(server.Close)
			sdk := NewSDKWithURL(server.URL)
			t.Cleanup(sdk.Close)

			require.True(t, sdk.batcher.Push(OperationRecord{}))
			require.True(t, sdk.batcher.Push(OperationRecord{}))
			sdk.Close()

			require.Equal(t, tc.wantDropped, sdk.batcher.DroppedCount())
		})
	}
}
