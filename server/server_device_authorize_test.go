package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/server/device"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

func TestHandleDeviceCode(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	tests := []struct {
		testName               string
		clientID               string
		codeChallengeMethod    string
		requestType            string
		scopes                 []string
		expectedResponseCode   int
		expectedContentType    string
		expectedServerResponse string
	}{
		{
			testName:             "New Code",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
		{
			testName:             "Invalid request Type (GET)",
			clientID:             "test",
			requestType:          "GET",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusBadRequest,
			expectedContentType:  "application/json",
		},
		{
			testName:             "New Code with valid PKCE",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{"openid", "profile", "email"},
			codeChallengeMethod:  "S256",
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
		{
			testName:             "Invalid code challenge method",
			clientID:             "test",
			requestType:          "POST",
			codeChallengeMethod:  "invalid",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusBadRequest,
			expectedContentType:  "application/json",
		},
		{
			testName:             "New Code without scope",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{},
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer += "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			if err := s.storage.CreateClient(t.Context(), storage.Client{ID: "test", Public: true}); err != nil {
				t.Fatal(err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "device/code")

			data := url.Values{}
			data.Set("client_id", tc.clientID)
			data.Set("code_challenge_method", tc.codeChallengeMethod)
			for _, scope := range tc.scopes {
				data.Add("scope", scope)
			}
			req, _ := http.NewRequest(tc.requestType, u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedResponseCode {
				t.Errorf("Unexpected Response Type.  Expected %v got %v", tc.expectedResponseCode, rr.Code)
			}

			if rr.Header().Get("content-type") != tc.expectedContentType {
				t.Errorf("Unexpected Response Content Type.  Expected %v got %v", tc.expectedContentType, rr.Header().Get("content-type"))
			}

			body, err := io.ReadAll(rr.Body)
			if err != nil {
				t.Errorf("Could read token response %v", err)
			}
			if tc.expectedResponseCode == http.StatusOK {
				var resp device.DeviceCodeResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Errorf("Unexpected Device Code Response Format %v", string(body))
				}
			}
		})
	}
}

// A challenge-less client gets a server-minted S256 pair on the device request
// (its verifier never reaches the browser), while the device token keeps the
// client pair so the token poll only demands verifiers from PKCE clients.
func TestDeviceCodeServerPKCE(t *testing.T) {
	clientChallenge := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	tests := []struct {
		name                string
		codeChallenge       string
		codeChallengeMethod string
		wantChallenge       string
		wantMethod          string
		wantVerifier        bool
	}{
		{name: "no client challenge mints a server pair", wantMethod: "S256", wantVerifier: true},
		{
			name:                "client challenge is kept for the poll",
			codeChallenge:       clientChallenge,
			codeChallengeMethod: "S256",
			wantChallenge:       clientChallenge,
			wantMethod:          "S256",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			httpServer, s := newTestServer(t, nil)
			defer httpServer.Close()

			if err := s.storage.CreateClient(t.Context(), storage.Client{ID: "test", Public: true}); err != nil {
				t.Fatal(err)
			}

			data := url.Values{"client_id": {"test"}}
			if tc.codeChallenge != "" {
				data.Set("code_challenge", tc.codeChallenge)
				data.Set("code_challenge_method", tc.codeChallengeMethod)
			}
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body)
			}

			var resp device.DeviceCodeResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}

			deviceReq, err := s.storage.GetDeviceRequest(t.Context(), resp.UserCode)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantVerifier {
				if deviceReq.PKCE.CodeChallenge == "" || deviceReq.PKCE.CodeChallengeMethod != tc.wantMethod {
					t.Errorf("device request PKCE = %+v, want a server-minted %q challenge", deviceReq.PKCE, tc.wantMethod)
				}
			} else if deviceReq.PKCE.CodeChallenge != tc.wantChallenge || deviceReq.PKCE.CodeChallengeMethod != tc.wantMethod {
				t.Errorf("device request PKCE = %+v, want challenge %q method %q", deviceReq.PKCE, tc.wantChallenge, tc.wantMethod)
			}
			deviceToken, err := s.storage.GetDeviceToken(t.Context(), resp.DeviceCode)
			if err != nil {
				t.Fatal(err)
			}
			if deviceToken.PKCE.CodeChallenge != tc.codeChallenge {
				t.Errorf("device token PKCE = %+v, want the client challenge %q", deviceToken.PKCE, tc.codeChallenge)
			}
			if !tc.wantVerifier {
				if deviceReq.CodeVerifier != "" {
					t.Errorf("unexpected server verifier %q for a PKCE client", deviceReq.CodeVerifier)
				}
				return
			}
			// RFC 7636: a verifier is 43 chars of the unreserved URL-safe alphabet.
			if len(deviceReq.CodeVerifier) != 43 {
				t.Errorf("server verifier %q is not 43 chars", deviceReq.CodeVerifier)
			}
			challenge, err := oauth2.CalculateCodeChallenge(deviceReq.CodeVerifier, oauth2.PKCEMethodS256)
			if err != nil {
				t.Fatal(err)
			}
			if challenge != deviceReq.PKCE.CodeChallenge {
				t.Errorf("challenge %q is not S256(%q)", deviceReq.PKCE.CodeChallenge, deviceReq.CodeVerifier)
			}
		})
	}
}

func TestVerifyCodeResponse(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	tests := []struct {
		testName                    string
		testDeviceRequest           storage.DeviceRequest
		userCode                    string
		expectedResponseCode        int
		expectedAuthPath            string
		shouldRedirectToAuth        bool
		expectedCodeChallenge       string
		expectedCodeChallengeMethod string
	}{
		{
			testName: "Unknown user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
			},
			userCode:             "CODE-TEST",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Expired user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(-5 * time.Minute),
			},
			userCode:             "ABCD-WXYZ",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "No user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(-5 * time.Minute),
			},
			userCode:             "",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Valid user code, expect redirect to auth endpoint with device callback",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
			},
			userCode:             "ABCD-WXYZ",
			expectedResponseCode: http.StatusFound,
			expectedAuthPath:     "/auth",
			shouldRedirectToAuth: true,
		},
		{
			testName: "Valid user code with PKCE, expect challenge carried to auth endpoint",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
				PKCE: storage.PKCE{
					CodeChallenge:       "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
					CodeChallengeMethod: "S256",
				},
			},
			userCode:                    "ABCD-WXYZ",
			expectedResponseCode:        http.StatusFound,
			expectedAuthPath:            "/auth",
			shouldRedirectToAuth:        true,
			expectedCodeChallenge:       "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
			expectedCodeChallengeMethod: "S256",
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			ctx := t.Context()

			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer += "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			if err := s.storage.CreateDeviceRequest(ctx, tc.testDeviceRequest); err != nil {
				t.Fatalf("Failed to store device token %v", err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}

			u.Path = path.Join(u.Path, "device/auth/verify_code")
			data := url.Values{}
			data.Set("user_code", tc.userCode)
			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedResponseCode {
				t.Errorf("Unexpected Response Type.  Expected %v got %v", tc.expectedResponseCode, rr.Code)
			}

			location := rr.Header().Get("Location")
			if rr.Code == http.StatusFound && tc.shouldRedirectToAuth {
				// Parse the redirect location
				redirectURL, err := url.Parse(location)
				if err != nil {
					t.Errorf("Could not parse redirect URL: %v", err)
					return
				}

				// Check that the redirect path contains /auth
				if !strings.Contains(redirectURL.Path, tc.expectedAuthPath) {
					t.Errorf("Invalid Redirect Path. Expected to contain %q got %q", tc.expectedAuthPath, redirectURL.Path)
				}

				// Check that redirect_uri parameter contains /device/callback
				if !strings.Contains(location, "redirect_uri=%2Fnon-root-path%2Fdevice%2Fcallback") {
					t.Errorf("Invalid redirect_uri parameter. Expected to contain /device/callback (URL encoded), got %v", location)
				}

				// Check that the device's PKCE challenge is carried to /auth.
				if tc.expectedCodeChallenge != "" {
					q := redirectURL.Query()
					if q.Get("code_challenge") != tc.expectedCodeChallenge {
						t.Errorf("Invalid code_challenge parameter. Expected %q got %q", tc.expectedCodeChallenge, q.Get("code_challenge"))
					}
					if q.Get("code_challenge_method") != tc.expectedCodeChallengeMethod {
						t.Errorf("Invalid code_challenge_method parameter. Expected %q got %q", tc.expectedCodeChallengeMethod, q.Get("code_challenge_method"))
					}
				}
			}
		})
	}
}

func TestDeviceCodeClientAuthentication(t *testing.T) {
	tests := []struct {
		name         string
		form         url.Values
		basicID      string
		basicSecret  string
		expectedCode int
		expectedID   string
	}{
		{"secret in form", url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}, "", "", http.StatusOK, "conf"},
		{"secret in basic auth", url.Values{}, "conf", "s3cret", http.StatusOK, "conf"},
		{"missing client", url.Values{}, "", "", http.StatusUnauthorized, ""},
		{"unknown client", url.Values{"client_id": {"nope"}}, "", "", http.StatusUnauthorized, ""},
		{"wrong secret in form", url.Values{"client_id": {"conf"}, "client_secret": {"wrong"}}, "", "", http.StatusUnauthorized, ""},
		{"wrong secret in basic auth", url.Values{}, "conf", "wrong", http.StatusUnauthorized, ""},
		{"basic auth wins over form", url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}, "conf", "wrong", http.StatusUnauthorized, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			httpServer, s := newTestServer(t, nil)
			defer httpServer.Close()

			err := s.storage.CreateClient(t.Context(), storage.Client{
				ID:           "conf",
				Secret:       "s3cret",
				RedirectURIs: []string{s.issuerURL.AbsPath("/device/callback")},
			})
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basicID != "" {
				req.SetBasicAuth(tc.basicID, tc.basicSecret)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Fatalf("expected status %d, got %d: %s", tc.expectedCode, rr.Code, rr.Body)
			}
			if tc.expectedID == "" {
				return
			}
			var resp device.DeviceCodeResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			dr, err := s.storage.GetDeviceRequest(t.Context(), resp.UserCode)
			if err != nil {
				t.Fatal(err)
			}
			if dr.ClientID != tc.expectedID {
				t.Errorf("stored client_id %q, want %q", dr.ClientID, tc.expectedID)
			}
		})
	}
}
