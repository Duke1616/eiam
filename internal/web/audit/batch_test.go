package audit

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Duke1616/eiam/internal/domain"
	auditmocks "github.com/Duke1616/eiam/internal/event/audit/mocks"
	"github.com/ecodeclub/ginx"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestHandler_ReportBatchOperations(t *testing.T) {
	queueErr := errors.New("审计队列不可用")
	testCases := []struct {
		name        string
		results     []error
		wantCode    int
		wantReceipt gin.H
	}{
		{
			name:        "空批次不调用生产者",
			wantReceipt: gin.H{"received": 0, "accepted": 0, "failed": 0},
		},
		{
			name:        "全部入队",
			results:     []error{nil, nil},
			wantReceipt: gin.H{"received": 2, "accepted": 2, "failed": 0},
		},
		{
			name:        "中途失败继续处理后续记录",
			results:     []error{nil, queueErr, nil},
			wantCode:    4011203,
			wantReceipt: gin.H{"received": 3, "accepted": 2, "failed": 1},
		},
		{
			name:        "全部失败时不返回成功",
			results:     []error{queueErr, queueErr},
			wantCode:    4011203,
			wantReceipt: gin.H{"received": 2, "accepted": 0, "failed": 2},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			producer := auditmocks.NewMockIAuditProducer(gomock.NewController(t))
			records := make([]OperationLogRecord, len(tc.results))
			for i, err := range tc.results {
				id := int64(i + 1)
				records[i] = OperationLogRecord{TenantID: 42, OperatorID: id}
				producer.EXPECT().
					RecordOperation(gomock.Any(), domain.OperationLog{TenantID: 42, OperatorID: id}).
					Return(err)
			}
			handler := NewHandler(nil, producer, nil)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/api/audit/batch", nil)

			result, err := handler.ReportBatchOperations(&ginx.Context{Context: c}, BatchOperationReq{Records: records})

			require.NoError(t, err)
			require.EqualValues(t, tc.wantCode, result.Code)
			require.Equal(t, tc.wantReceipt, result.Data)
		})
	}
}
