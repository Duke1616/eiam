package http

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Duke1616/eiam/pkg/web/capability"
	"github.com/stretchr/testify/require"
)

func TestReportCachesOnlySuccessfulResponse(t *testing.T) {
	testCases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "业务成功", body: `{"code":0}`},
		{name: "HTTP 200 业务失败", body: `{"code":400,"msg":"服务未注册"}`, wantErr: true},
		{name: "响应缺少业务状态", body: `{}`, wantErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: reportTransport(tc.body)}
			reporter := httpReporter{endpoint: "http://discovery.test", client: client}
			req := capability.SyncRequest{Service: "headscale"}
			err := reporter.doReport(context.Background(), req)
			if tc.wantErr {
				require.Error(t, err)
				require.Empty(t, reporter.lastReportedHash)
			} else {
				require.NoError(t, err)
				require.Equal(t, req.Hash(), reporter.lastReportedHash)
			}
		})
	}
}

type reportTransport string

func (body reportTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(string(body))),
	}, nil
}
