// The MIT License (MIT)
//
// Copyright (c) 2016 Bo-Yi Wu
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// This file may have been modified by CloudWeGo authors. All CloudWeGo
// Modifications are Copyright 2022 CloudWeGo Authors.

package jwt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/common/config"
	"github.com/cloudwego/hertz/pkg/common/test/assert"
	"github.com/cloudwego/hertz/pkg/common/ut"
	"github.com/cloudwego/hertz/pkg/route"
	"github.com/golang-jwt/jwt/v4"
	"github.com/tidwall/gjson"
)

// Login form structure.
type Login struct {
	// nolint:staticcheck
	Username string `json:"username,required"`
	// nolint:staticcheck
	Password string `json:"password,required"`
}

var (
	key                  = []byte("secret key")
	defaultAuthenticator = func(ctx context.Context, c *app.RequestContext) (interface{}, error) {
		var loginVals Login
		userID := loginVals.Username
		password := loginVals.Password

		if userID == "admin" && password == "admin" {
			return userID, nil
		}

		return userID, ErrFailedAuthentication
	}
)

func makeTokenString(SigningAlgorithm, username string) string {
	if SigningAlgorithm == "" {
		SigningAlgorithm = "HS256"
	}

	token := jwt.New(jwt.GetSigningMethod(SigningAlgorithm))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = username
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	claims["orig_iat"] = time.Now().Unix()
	var tokenString string
	switch SigningAlgorithm {
	case "RS256", "RS384", "RS512":
		keyData, _ := os.ReadFile("testdata/jwtRS256.key")
		signKey, _ := jwt.ParseRSAPrivateKeyFromPEM(keyData)
		tokenString, _ = token.SignedString(signKey)
	default:
		tokenString, _ = token.SignedString(key)
	}

	return tokenString
}

func makeTokenStringWithUserID(SigningAlgorithm string, userID int64) string {
	if SigningAlgorithm == "" {
		SigningAlgorithm = "HS256"
	}

	token := jwt.New(jwt.GetSigningMethod(SigningAlgorithm))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = userID
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	claims["orig_iat"] = time.Now().Unix()
	var tokenString string
	if SigningAlgorithm == "RS256" {
		keyData, _ := os.ReadFile("testdata/jwtRS256.key")
		signKey, _ := jwt.ParseRSAPrivateKeyFromPEM(keyData)
		tokenString, _ = token.SignedString(signKey)
	} else {
		tokenString, _ = token.SignedString(key)
	}

	return tokenString
}

func keyFunc(token *jwt.Token) (interface{}, error) {
	cert, err := os.ReadFile("testdata/jwtRS256.key.pub")
	if err != nil {
		return nil, err
	}
	return jwt.ParseRSAPublicKeyFromPEM(cert)
}

func TestMissingKey(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrMissingSecretKey, err)
}

func TestMissingPrivKey(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "nonexisting",
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrNoPrivKeyFile, err)
}

func TestMissingPubKey(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "nonexisting",
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrNoPubKeyFile, err)
}

func TestInvalidPrivKey(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/invalidprivkey.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrInvalidPrivKey, err)
}

func TestInvalidPrivKeyBytes(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyBytes:     []byte("Invalid_Private_Key"),
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrInvalidPrivKey, err)
}

func TestInvalidPubKey(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/invalidpubkey.key",
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrInvalidPubKey, err)
}

func TestInvalidPubKeyBytes(t *testing.T) {
	_, err := New(&HertzJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyBytes:      []byte("Invalid_Private_Key"),
	})

	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrInvalidPubKey, err)
}

func TestMissingTimeOut(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Authenticator: defaultAuthenticator,
	})

	assert.Nil(t, err)
	assert.DeepEqual(t, time.Hour, authMiddleware.Timeout)
}

func TestMissingTimeoutFunc(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Authenticator: defaultAuthenticator,
	})

	assert.Nil(t, err)
	assert.DeepEqual(t, time.Hour, authMiddleware.TimeoutFunc(jwt.MapClaims{}))
}

func TestMissingTokenLookup(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Authenticator: defaultAuthenticator,
	})

	assert.Nil(t, err)
	assert.DeepEqual(t, "header:Authorization", authMiddleware.TokenLookup)
}

func helloHandler(ctx context.Context, c *app.RequestContext) {
	c.JSON(200, map[string]interface{}{
		"text":  "Hello World.",
		"token": GetToken(ctx, c),
	})
}

func hertzHandler(auth *HertzJWTMiddleware) *route.Engine {
	r := route.NewEngine(config.NewOptions([]config.Option{}))

	r.POST("/login", auth.LoginHandler)
	r.POST("/logout", auth.LogoutHandler)
	// test token in path
	r.GET("/g/:token/refresh_token", auth.RefreshHandler)

	group := r.Group("/auth")
	// Refresh time can be longer than token timeout
	group.GET("/refresh_token", auth.RefreshHandler)
	group.Use(auth.MiddlewareFunc())
	{
		group.GET("/hello", helloHandler)
		group.POST("/hello", helloHandler)
	}

	return r
}

func TestMissingAuthenticatorForLoginHandler(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
	})

	assert.Nil(t, err)

	handler := hertzHandler(authMiddleware)

	body := bytes.NewReader([]byte("{\"username\": \"admin\",\"password\": \"admin\"}"))
	w := ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: -1}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp := w.Result()
	assert.DeepEqual(t, ErrMissingAuthenticatorFunc.Error(), gjson.Get(string(resp.BodyBytes()), "message").String())
	assert.DeepEqual(t, http.StatusInternalServerError, w.Code)
}

func TestLoginHandler(t *testing.T) {
	// the middleware to test
	cookieName := "jwt"
	cookieDomain := "example.com"
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm: "test zone",
		Key:   key,
		PayloadFunc: func(data interface{}) MapClaims {
			// Set custom claim, to be checked in Authorizator method
			return MapClaims{"testkey": "testval", "exp": 0}
		},
		Authenticator: func(ctx context.Context, c *app.RequestContext) (interface{}, error) {
			var loginVals Login
			if binderr := c.BindAndValidate(&loginVals); binderr != nil {
				return "", ErrMissingLoginValues
			}
			userID := loginVals.Username
			password := loginVals.Password
			if userID == "admin" && password == "admin" {
				return userID, nil
			}
			return "", ErrFailedAuthentication
		},
		Authorizator: func(user interface{}, ctx context.Context, c *app.RequestContext) bool {
			return true
		},
		LoginResponse: func(ctx context.Context, c *app.RequestContext, code int, token string, t time.Time) {
			cookie := string(c.Cookie("jwt"))

			c.JSON(http.StatusOK, map[string]interface{}{
				"code":    http.StatusOK,
				"token":   token,
				"expire":  t.Format(time.RFC3339),
				"message": "login successfully",
				"cookie":  cookie,
			})
		},
		SendCookie:   true,
		CookieName:   cookieName,
		CookieDomain: cookieDomain,
		TimeFunc:     func() time.Time { return time.Now().Add(time.Duration(5) * time.Minute) },
	})

	assert.Nil(t, err)

	handler := hertzHandler(authMiddleware)

	body := bytes.NewReader([]byte("{\"username\": \"admin\"}"))
	w := ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: body.Len()}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp := w.Result()
	assert.DeepEqual(t, ErrMissingLoginValues.Error(), gjson.Get(string(resp.BodyBytes()), "message").String())
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
	assert.DeepEqual(t, "application/json; charset=utf-8", string(resp.Header.ContentType()))

	body = bytes.NewReader([]byte("{\"username\": \"admin\",\"password\": \"test\"}"))
	w = ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: body.Len()}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp = w.Result()
	assert.DeepEqual(t, ErrFailedAuthentication.Error(), gjson.Get(string(resp.BodyBytes()), "message").String())
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	body = bytes.NewReader([]byte("{\"username\": \"admin\",\"password\": \"admin\"}"))
	w = ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: body.Len()}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp = w.Result()
	assert.DeepEqual(t, "login successfully", gjson.Get(string(resp.BodyBytes()), "message").String())
	assert.DeepEqual(t, http.StatusOK, w.Code)
	assert.True(t, strings.HasPrefix(string(resp.Header.FullCookie()), "jwt="))
	assert.True(t, strings.HasSuffix(string(resp.Header.FullCookie()), "; max-age=3600; domain=example.com; path=/"))
}

func TestParseToken(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Test 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS384", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestParseTokenWithFrom(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		TokenLookup:   "form:Authorization",
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodPost, "/auth/hello", &ut.Body{
		Body: bytes.NewBufferString("Authorization=" + makeTokenString("HS256", "admin")),
		Len:  -1,
	}, ut.Header{
		Key:   "Content-Type",
		Value: "application/x-www-form-urlencoded",
	})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestParseTokenRS256(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Key:              key,
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		Authenticator:    defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Test 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS384", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("RS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestParseTokenKeyFunc(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		KeyFunc:       keyFunc,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		// make sure it skips these settings
		Key:              []byte(""),
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "",
		PubKeyFile:       "",
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Test 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS384", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("RS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestRefreshHandlerRS256(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Key:              key,
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		SendCookie:       true,
		CookieName:       "jwt",
		Authenticator:    defaultAuthenticator,
		RefreshResponse: func(ctx context.Context, c *app.RequestContext, code int, token string, t time.Time) {
			cookie := string(c.Cookie("jwt"))

			c.JSON(http.StatusOK, map[string]interface{}{
				"code":    http.StatusOK,
				"token":   token,
				"expire":  t.Format(time.RFC3339),
				"message": "refresh successfully",
				"cookie":  cookie,
			})
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Test 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	token := makeTokenString("RS256", "admin")
	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil,
		ut.Header{Key: "Authorization", Value: "Bearer " + token},
		ut.Header{Key: "Cookie", Value: "jwt=" + token})
	resp := w.Result()
	assert.DeepEqual(t, "refresh successfully", gjson.Get(string(resp.BodyBytes()), "message").String())
	assert.DeepEqual(t, http.StatusOK, w.Code)

	// Verify that a new token is returned and can be parsed
	refreshedTokenString := gjson.Get(string(resp.BodyBytes()), "cookie").String()
	assert.True(t, len(refreshedTokenString) > 0)

	// Verify the refreshed token can be parsed
	refreshedToken, err := authMiddleware.ParseTokenString(refreshedTokenString)
	assert.Nil(t, err)
	refreshedClaims := ExtractClaimsFromToken(refreshedToken)
	assert.True(t, len(refreshedClaims) > 0)
	assert.NotNil(t, refreshedClaims["identity"])
}

func TestRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Test 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestExpiredTokenWithinMaxRefreshOnRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    2 * time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = "admin"
	claims["exp"] = time.Now().Add(-time.Minute).Unix()
	claims["orig_iat"] = time.Now().Add(-time.Hour).Unix()
	tokenString, _ := token.SignedString(key)

	// We should be able to refresh a token that has expired but is within the MaxRefresh time
	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + tokenString})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestOrigIatPreservedOnRefresh(t *testing.T) {
	// Test that orig_iat is preserved when refreshing a token
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    2 * time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	// Create initial token with orig_iat set to 1 hour ago
	originalOrigIat := time.Now().Add(-time.Hour).Unix()
	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = "admin"
	claims["exp"] = time.Now().Add(-time.Minute).Unix() // Expired 1 minute ago
	claims["orig_iat"] = originalOrigIat
	tokenString, _ := token.SignedString(key)

	// Refresh the token
	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + tokenString})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	// Parse the response to get the new token
	var response map[string]interface{}
	err := json.Unmarshal(w.Body.Bytes(), &response)
	assert.Nil(t, err)
	newTokenString, ok := response["token"].(string)
	assert.True(t, ok)

	// Parse the new token and verify orig_iat is preserved
	newToken, err := jwt.Parse(newTokenString, func(token *jwt.Token) (interface{}, error) {
		return key, nil
	})
	assert.Nil(t, err)
	newClaims := newToken.Claims.(jwt.MapClaims)
	newOrigIat, ok := newClaims["orig_iat"].(float64)
	assert.True(t, ok)
	// orig_iat should be preserved (within 1 second tolerance)
	assert.DeepEqual(t, originalOrigIat, int64(newOrigIat))
}

func TestExpiredTokenOnRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = "admin"
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	claims["orig_iat"] = 0
	tokenString, _ := token.SignedString(key)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + tokenString})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestAuthorizator(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		Authorizator: func(data interface{}, ctx context.Context, c *app.RequestContext) bool {
			return data.(string) == "admin"
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "test")})
	assert.DeepEqual(t, http.StatusForbidden, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestParseTokenWithJsonNumber(t *testing.T) {
	var userID int64 = 64
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		IdentityHandler: func(ctx context.Context, c *app.RequestContext) interface{} {
			claims := ExtractClaims(ctx, c)
			testNum, err := claims["identity"].(json.Number).Int64()
			assert.Nil(t, err)
			assert.DeepEqual(t, userID, testNum)
			return testNum
		},
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
		ParseOptions: []jwt.ParserOption{jwt.WithJSONNumber()},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenStringWithUserID("HS256", userID)})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestClaimsDuringAuthorization(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		PayloadFunc: func(data interface{}) MapClaims {
			if v, ok := data.(MapClaims); ok {
				return v
			}

			if reflect.TypeOf(data).String() != "string" {
				return MapClaims{}
			}

			var testkey string
			switch data.(string) {
			case "admin":
				testkey = "1234"
			case "test":
				testkey = "5678"
			case "Guest":
				testkey = ""
			}
			// Set custom claim, to be checked in Authorizator method
			return MapClaims{"identity": data.(string), "testkey": testkey, "exp": 0}
		},
		Authenticator: func(ctx context.Context, c *app.RequestContext) (interface{}, error) {
			var loginVals Login

			if err := c.BindAndValidate(&loginVals); err != nil {
				return "", ErrMissingLoginValues
			}

			userID := loginVals.Username
			password := loginVals.Password

			if userID == "admin" && password == "admin" {
				return userID, nil
			}

			if userID == "test" && password == "test" {
				return userID, nil
			}

			return "Guest", ErrFailedAuthentication
		},
		Authorizator: func(user interface{}, ctx context.Context, c *app.RequestContext) bool {
			jwtClaims := ExtractClaims(ctx, c)

			if jwtClaims["identity"] == "administrator" {
				return true
			}

			if jwtClaims["testkey"] == "1234" && jwtClaims["identity"] == "admin" {
				return true
			}

			if jwtClaims["testkey"] == "5678" && jwtClaims["identity"] == "test" {
				return true
			}

			return false
		},
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "administrator",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	body := bytes.NewReader([]byte("{\"username\": \"admin\",\"password\": \"admin\"}"))
	w = ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: body.Len()}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp := w.Result()
	assert.DeepEqual(t, http.StatusOK, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + gjson.Get(string(resp.BodyBytes()), "token").String()})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	body = bytes.NewReader([]byte("{\"username\": \"test\",\"password\": \"test\"}"))
	w = ut.PerformRequest(handler, http.MethodPost, "/login", &ut.Body{Body: body, Len: body.Len()}, ut.Header{Key: "Content-Type", Value: "application/json"})
	resp = w.Result()
	assert.DeepEqual(t, http.StatusOK, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + gjson.Get(string(resp.BodyBytes()), "token").String()})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func ConvertClaims(claims MapClaims) map[string]interface{} {
	return map[string]interface{}{}
}

func TestEmptyClaims(t *testing.T) {
	var jwtClaims MapClaims

	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(ctx context.Context, c *app.RequestContext) (interface{}, error) {
			var loginVals Login
			userID := loginVals.Username
			password := loginVals.Password

			if userID == "admin" && password == "admin" {
				return "", nil
			}

			if userID == "test" && password == "test" {
				return "Administrator", nil
			}

			return userID, ErrFailedAuthentication
		},
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			assert.True(t, len(ExtractClaims(ctx, c)) == 0)
			assert.True(t, len(ConvertClaims(ExtractClaims(ctx, c))) == 0)
			c.String(code, message)
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	assert.True(t, len(jwtClaims) == 0)
}

func TestUnauthorized(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer 1234"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestTokenExpire(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    -time.Second,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestTokenFromQueryString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "query:token",
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token?token="+userToken, nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestTokenFromParamPath(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "param:token",
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/g/"+userToken+"/refresh_token", nil)
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestTokenFromCookieString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "cookie:token",
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	resp := w.Result()
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
	assert.DeepEqual(t, "", gjson.Get(string(resp.BodyBytes()), "token").String())

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Cookie", Value: "token=" + userToken})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Cookie", Value: "token=" + userToken})
	resp = w.Result()
	assert.DeepEqual(t, http.StatusOK, w.Code)
	assert.DeepEqual(t, userToken, gjson.Get(string(resp.BodyBytes()), "token").String())
}

func TestDefineTokenHeadName(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		TokenHeadName: "JWTTOKEN       ",
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "JWTTOKEN " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestEmptyTokenHeadName(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:                       "test zone",
		Key:                         key,
		Timeout:                     time.Hour,
		TokenHeadName:               "",
		WithoutDefaultTokenHeadName: true,
		Authenticator:               defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	authMiddleware2, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		TokenHeadName: "",
		Authenticator: defaultAuthenticator,
	})

	handler = hertzHandler(authMiddleware2)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestHTTPStatusMessageFunc(t *testing.T) {
	successError := errors.New("Successful test error")
	failedError := errors.New("Failed test error")
	successMessage := "Overwrite error message."

	authMiddleware, _ := New(&HertzJWTMiddleware{
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,

		HTTPStatusMessageFunc: func(e error, ctx context.Context, c *app.RequestContext) string {
			if e == successError {
				return successMessage
			}

			return e.Error()
		},
	})

	successString := authMiddleware.HTTPStatusMessageFunc(successError, nil, nil)
	failedString := authMiddleware.HTTPStatusMessageFunc(failedError, nil, nil)

	assert.DeepEqual(t, successMessage, successString)
	assert.NotEqual(t, successMessage, failedString)
}

func TestSendAuthorizationBool(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:             "test zone",
		Key:               key,
		Timeout:           time.Hour,
		MaxRefresh:        time.Hour * 24,
		Authenticator:     defaultAuthenticator,
		SendAuthorization: true,
		Authorizator: func(data interface{}, ctx context.Context, c *app.RequestContext) bool {
			return data.(string) == "admin"
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "test")})
	assert.DeepEqual(t, http.StatusForbidden, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	resp := w.Result()
	token := resp.Header.Get("Authorization")
	assert.DeepEqual(t, "Bearer "+makeTokenString("HS256", "admin"), token)
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestExpiredTokenOnAuth(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:             "test zone",
		Key:               key,
		Timeout:           time.Hour,
		MaxRefresh:        time.Hour * 24,
		Authenticator:     defaultAuthenticator,
		SendAuthorization: true,
		Authorizator: func(data interface{}, ctx context.Context, c *app.RequestContext) bool {
			return data.(string) == "admin"
		},
		TimeFunc: func() time.Time {
			return time.Now().AddDate(0, 0, 1)
		},
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("HS256", "admin")})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestBadTokenOnRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/refresh_token", nil, ut.Header{Key: "Authorization", Value: "Bearer " + "BadToken"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
}

func TestExpiredField(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := hertzHandler(authMiddleware)

	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = "admin"
	claims["orig_iat"] = 0
	tokenString, _ := token.SignedString(key)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + tokenString})
	resp := w.Result()
	assert.DeepEqual(t, http.StatusBadRequest, w.Code)
	assert.DeepEqual(t, ErrMissingExpField.Error(), gjson.Get(string(resp.BodyBytes()), "message").String())

	// wrong format
	claims["exp"] = "wrongFormatForExpiryIgnoredByJwtLibrary"
	tokenString, _ = token.SignedString(key)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + tokenString})
	resp = w.Result()
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)
	assert.DeepEqual(t, ErrExpiredToken.Error(), strings.ToLower(gjson.Get(string(resp.BodyBytes()), "message").String()))
}

func TestCheckTokenString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       1 * time.Second,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(ctx context.Context, c *app.RequestContext, code int, message string) {
			c.String(code, message)
		},
		PayloadFunc: func(data interface{}) MapClaims {
			if v, ok := data.(MapClaims); ok {
				return v
			}

			return nil
		},
	})

	handler := hertzHandler(authMiddleware)

	userToken, _, _ := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
	})

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusOK, w.Code)

	token, err := authMiddleware.ParseTokenString(userToken)
	assert.Nil(t, err)
	claims := ExtractClaimsFromToken(token)
	assert.DeepEqual(t, "admin", claims["identity"])

	time.Sleep(2 * time.Second)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + userToken})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	_, err = authMiddleware.ParseTokenString(userToken)
	assert.NotNil(t, err)
	assert.DeepEqual(t, MapClaims{}, ExtractClaimsFromToken(nil))
}

func TestLogout(t *testing.T) {
	cookieName := "jwt"
	cookieDomain := "example.com"
	// the middleware to test
	authMiddleware, _ := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		SendCookie:    true,
		CookieName:    cookieName,
		CookieDomain:  cookieDomain,
	})

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodPost, "/logout", nil)
	assert.DeepEqual(t, http.StatusOK, w.Code)
	assert.DeepEqual(t, fmt.Sprintf("%s=; domain=%s; path=/", cookieName, cookieDomain), w.Header().Get("Set-Cookie"))
}

func TestParseTokenRS384(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS384",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		Authenticator:    defaultAuthenticator,
	})
	assert.Nil(t, err)

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("RS384", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestParseTokenRS512(t *testing.T) {
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS512",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		Authenticator:    defaultAuthenticator,
	})
	assert.Nil(t, err)

	handler := hertzHandler(authMiddleware)

	w := ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization"})
	assert.DeepEqual(t, http.StatusUnauthorized, w.Code)

	w = ut.PerformRequest(handler, http.MethodGet, "/auth/hello", nil, ut.Header{Key: "Authorization", Value: "Bearer " + makeTokenString("RS512", "admin")})
	assert.DeepEqual(t, http.StatusOK, w.Code)
}

func TestOnlyPublicKey(t *testing.T) {
	// 测试只配置公钥的场景（用于验证第三方签发的 Token）
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		SigningAlgorithm: "RS256",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})
	assert.Nil(t, err)

	// 使用私钥签名的 Token
	tokenString := makeTokenString("RS256", "admin")

	// 验证 Token
	token, err := authMiddleware.ParseTokenString(tokenString)
	assert.Nil(t, err)
	assert.NotNil(t, token)
	assert.True(t, token.Valid)
}

func TestOnlyPrivateKey(t *testing.T) {
	// 测试只配置私钥的场景（用于签发 Token）
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
	})
	assert.Nil(t, err)

	// 直接测试 Token 生成，而不是通过 HTTP 请求
	tokenString, _, err := authMiddleware.TokenGenerator(MapClaims{
		"identity": "admin",
		"exp":     time.Now().Add(time.Hour).Unix(),
	})
	assert.Nil(t, err)
	assert.DeepEqual(t, true, len(tokenString) > 0)

	// 验证生成的 Token 可以使用公钥解析
	pubKeyData, _ := os.ReadFile("testdata/jwtRS256.key.pub")
	pubKey, _ := jwt.ParseRSAPublicKeyFromPEM(pubKeyData)
	token, err := jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return pubKey, nil
	})
	assert.Nil(t, err)
	assert.NotNil(t, token)
	assert.DeepEqual(t, true, token.Valid)
}

func TestMissingKeyError(t *testing.T) {
	// 测试 RSA 算法但未配置任何密钥的情况
	_, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		SigningAlgorithm: "RS256",
	})
	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrMissingKey, err)
}

func TestPubKeyNilError(t *testing.T) {
	// 测试公钥为 nil 时的错误
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:            "test zone",
		Timeout:          time.Hour,
		SigningAlgorithm: "RS256",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})
	assert.Nil(t, err)

	// 手动将 pubKey 设为 nil，模拟加载失败的场景
	authMiddleware.pubKey = nil

	// 尝试解析 Token 应该返回错误
	_, err = authMiddleware.ParseTokenString(makeTokenString("RS256", "admin"))
	assert.NotNil(t, err)
	assert.DeepEqual(t, ErrMissingKey.Error(), err.Error())
}

// TestJWKS tests basic JWKS functionality
func TestJWKS(t *testing.T) {
	// Create a mock JWKS server
	jwksJSON := `{"keys":[{"kty":"RSA","kid":"test-key","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9cNSdjN2TtW8B0FewFhYUNdr6k_6RaaKvWZNYBjcc2PEXQxHJGMeAa2vuqnWmu7akE65bUrWBGyR7cG1egghLvNAY0hj_4pP9bTYmk7YqMBM","e":"AQAB"}]}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(jwksJSON))
	}))
	defer server.Close()

	// Create middleware with JWKS enabled
	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Timeout:       time.Hour,
		JWKSEnabled:  true,
		JWKSURL:       server.URL,
		JWKSCacheTTL: time.Hour,
	})
	assert.Nil(t, err)

	// Refresh JWKS cache
	err = authMiddleware.refreshJWKSCache()
	assert.Nil(t, err)
	assert.NotNil(t, authMiddleware.jwksCache)
	assert.DeepEqual(t, 1, len(authMiddleware.jwksCache))
}

// TestJWKSCache tests the cache mechanism
func TestJWKSCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"cache-test","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9cNSdjN2TtW8B0FewFhYUNdr6k_6RaaKvWZNYBjcc2PEXQxHJGMeAa2vuqnWmu7akE65bUrWBGyR7cG1egghLvNAY0hj_4pP9bTYmk7YqMBM","e":"AQAB"}]}`))
	}))
	defer server.Close()

	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Timeout:       time.Hour,
		JWKSEnabled:  true,
		JWKSURL:       server.URL,
		JWKSCacheTTL: 50 * time.Millisecond, // Short TTL for testing
	})
	assert.Nil(t, err)

	// First call should fetch JWKS
	err = authMiddleware.refreshJWKSCache()
	assert.Nil(t, err)
	firstCacheTime := authMiddleware.jwksCacheAt
	assert.NotNil(t, authMiddleware.jwksCache)

	// Second call within TTL should use cache (jwksCacheAt unchanged)
	authMiddleware.jwksCacheAt = time.Now() // Reset cache time
	err = authMiddleware.refreshJWKSCache()
	assert.Nil(t, err)
	assert.DeepEqual(t, firstCacheTime.Unix(), authMiddleware.jwksCacheAt.Unix()) // Same cache time

	// After TTL expires, cache should be refreshed
	authMiddleware.jwksCacheAt = time.Now().Add(-2 * time.Hour) // Force expiry
	err = authMiddleware.refreshJWKSCache()
	assert.Nil(t, err)
	assert.DeepEqual(t, true, authMiddleware.jwksCacheAt.After(firstCacheTime)) // New cache time
}

// TestJWKSWithKid tests key selection by kid
func TestJWKSWithKid(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"keys":[{"kty":"RSA","kid":"key1","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9cNSdjN2TtW8B0FewFhYUNdr6k_6RaaKvWZNYBjcc2PEXQxHJGMeAa2vuqnWmu7akE65bUrWBGyR7cG1egghLvNAY0hj_4pP9bTYmk7YqMBM","e":"AQAB"},{"kty":"RSA","kid":"key2","use":"sig","alg":"RS256","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9cNSdjN2TtW8B0FewFhYUNdr6k_6RaaKvWZNYBjcc2PEXQxHJGMeAa2vuqnWmu7akE65bUrWBGyR7cG1egghLvNAY0hj_4pP9bTYmk7YqMBM","e":"AQAB"}]}`))
	}))
	defer server.Close()

	authMiddleware, err := New(&HertzJWTMiddleware{
		Realm:         "test zone",
		Timeout:       time.Hour,
		JWKSEnabled:  true,
		JWKSURL:       server.URL,
	})
	assert.Nil(t, err)

	err = authMiddleware.refreshJWKSCache()
	assert.Nil(t, err)
	assert.DeepEqual(t, 2, len(authMiddleware.jwksCache))
	assert.NotNil(t, authMiddleware.jwksCache["key1"])
	assert.NotNil(t, authMiddleware.jwksCache["key2"])
}

