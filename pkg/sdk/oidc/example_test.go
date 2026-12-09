package oidc_test

import (
	"net/http"

	"github.com/Duke1616/eiam/pkg/ctxutil"
	"github.com/Duke1616/eiam/pkg/sdk/oidc"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

func Example() {
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:6379"})

	defer rdb.Close()

	sdk, err := oidc.New(oidc.Config{
		IssuerURL:         "https://eiam.example.com",
		ClientID:          "my-app",
		ClientSecret:      "xxx",
		RedirectURL:       "https://app.example.com/api/auth/callback",
		SessionSigningKey: "example-only-signing-key-32-bytes",
		CookieSecure:      true,
	}, rdb)

	if err != nil {
		panic(err)
	}
	engine := gin.Default()
	sdk.SetupRoutes(engine)

	api := engine.Group("/api")
	api.Use(sdk.Middleware())
	api.GET("/users", func(c *gin.Context) {
		ctx := c.Request.Context()
		c.JSON(http.StatusOK, gin.H{
			"uid": ctxutil.GetUserID(ctx), "username": ctxutil.GetUsername(ctx),
		})
	})

	engine.Run(":8080")
}
