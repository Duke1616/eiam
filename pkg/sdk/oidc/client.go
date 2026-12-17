package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-resty/resty/v2"
	"golang.org/x/oauth2"
)

type oidcClient struct {
	oauth oauth2.Config
	http  *resty.Client
}

func newOIDCClient(cfg Config) *oidcClient {
	rc := resty.New().SetTimeout(10 * time.Second).SetBaseURL(cfg.IssuerURL)
	return &oidcClient{
		http: rc,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{"openid", "profile", "email"},
			Endpoint: oauth2.Endpoint{
				AuthURL:   cfg.IssuerURL + "/oauth/v2/authorize",
				TokenURL:  cfg.IssuerURL + "/oauth/v2/token",
				AuthStyle: oauth2.AuthStyleInParams,
			},
		},
	}
}

type userInfo struct {
	Subject  string `json:"sub"`
	Username string `json:"preferred_username"`
	Name     string `json:"name"`
	TenantID int64  `json:"tenant_id"`
}

func (c *oidcClient) authURL(state, verifier string) string {
	return c.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
}

func (c *oidcClient) exchange(ctx context.Context, code, verifier string) (*oauth2.Token, error) {
	token, err := c.oauth.Exchange(c.oauthContext(ctx), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("交换授权码失败: %w", err)
	}
	return token, nil
}

func (c *oidcClient) userInfo(ctx context.Context, accessToken string) (userInfo, error) {
	var user userInfo
	resp, err := c.http.R().SetContext(ctx).SetAuthToken(accessToken).Get("/userinfo")
	if err != nil {
		return user, fmt.Errorf("请求 userinfo 失败: %w", err)
	}
	if resp.StatusCode() == http.StatusUnauthorized || resp.StatusCode() == http.StatusForbidden {
		return user, errInvalidSession
	}
	if !resp.IsSuccess() {
		return user, fmt.Errorf("userinfo 返回异常: status=%d", resp.StatusCode())
	}
	if err := json.Unmarshal(resp.Body(), &user); err != nil {
		return user, fmt.Errorf("解析 userinfo 失败: %w", err)
	}
	if user.Subject == "" {
		return user, errors.New("userinfo 缺少 sub")
	}
	return user, nil
}

func (c *oidcClient) refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	source := c.oauth.TokenSource(c.oauthContext(ctx), &oauth2.Token{RefreshToken: refreshToken})
	token, err := source.Token()
	if err != nil {
		var response *oauth2.RetrieveError
		if errors.As(err, &response) && response.ErrorCode == "invalid_grant" {
			return nil, errInvalidSession
		}
		return nil, fmt.Errorf("刷新 EIAM 令牌失败: %w", err)
	}
	return token, nil
}

func (c *oidcClient) oauthContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, c.http.GetClient())
}
