package saml

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Duke1616/eiam/internal/repository/cache"
	cachemocks "github.com/Duke1616/eiam/internal/repository/cache/mocks"
	"github.com/Duke1616/eiam/pkg/certx"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestRotateCertificate(t *testing.T) {
	seed, err := certx.GenerateSelfSigned(certx.CertConfig{CommonName: "initial", Validity: 24 * time.Hour})
	require.NoError(t, err)
	testCases := []struct {
		name           string
		days, wantDays int
		persistErr     error
	}{
		{"指定有效天数", 7, 7, nil},
		{"沿用配置天数", 0, 30, nil},
		{"集群持久化失败保留原证书", 7, 0, context.DeadlineExceeded},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := cachemocks.NewMockISamlCache(gomock.NewController(t))
			mgr, err := NewClusterCertificateManager(ctx, seed.CertPEM(), seed.KeyPEM(), 30, store)
			require.NoError(t, err)
			svc := samlService{certMgr: mgr}
			before := svc.GetCertificateDetail()
			oldKey := mgr.PrivateKey()
			var saved cache.SamlClusterCertificate
			store.EXPECT().SetClusterCertificate(ctx, defaultClusterCertKey, gomock.Any()).DoAndReturn(func(_ context.Context, _ string, c *cache.SamlClusterCertificate) error {
				require.Equal(t, before, svc.GetCertificateDetail())
				saved = *c
				return tc.persistErr
			})
			got, err := svc.RotateCertificate(ctx, tc.days)
			if tc.persistErr != nil {
				require.ErrorIs(t, err, tc.persistErr)
				require.Nil(t, got)
				require.Equal(t, before, svc.GetCertificateDetail())
				require.Same(t, oldKey, mgr.PrivateKey())
				return
			}
			require.NoError(t, err)
			require.NotNil(t, got)
			require.NotEqual(t, before.Fingerprint, got.Fingerprint)
			require.Equal(t, *got, svc.GetCertificateDetail())
			require.Equal(t, saved.CertPEM, svc.GetCertificatePEM())
			require.Equal(t, saved.KeyPEM, certx.EncodeKeyPEM(mgr.PrivateKey()))
			cert := mgr.Certificate()
			require.True(t, mgr.PrivateKey().PublicKey.Equal(cert.PublicKey))
			require.Equal(t, certx.FingerprintSHA256(cert.Raw), got.Fingerprint)
			require.Equal(t, got.Fingerprint, mgr.FingerprintSHA256())
			require.Equal(t, got.Subject, mgr.Subject())
			require.Equal(t, base64.StdEncoding.EncodeToString(cert.Raw), mgr.CertificateBase64DER())
			start, end := mgr.ValidityPeriod()
			require.Equal(t, time.Duration(tc.wantDays)*24*time.Hour, end.Sub(start))
		})
	}
}

func TestCertificateInitializationErrors(t *testing.T) {
	testCases := []struct {
		name, cert, key string
		cacheErr        error
	}{
		{"仅证书", "cert", " ", nil},
		{"仅私钥", "", "key", nil},
		{"静态证书损坏时禁止回退", "bad", "bad", nil},
		{"无法加载集群证书", "", "", context.Canceled},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := cachemocks.NewMockISamlCache(gomock.NewController(t))
			if tc.cacheErr != nil {
				store.EXPECT().GetOrSetClusterCertificate(ctx, defaultClusterCertKey, gomock.Any()).Return(nil, tc.cacheErr)
			}
			mgr, err := NewClusterCertificateManager(ctx, tc.cert, tc.key, 0, store)
			require.Nil(t, mgr)
			require.Error(t, err)
			if tc.cacheErr != nil {
				require.ErrorIs(t, err, tc.cacheErr)
			}
		})
	}
}
