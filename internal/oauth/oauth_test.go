package oauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEntryName(t *testing.T) {
	name := EntryName("linear", "https://mcp.linear.app/mcp")
	if name != EntryName("linear", "https://mcp.linear.app/mcp") {
		t.Error("the name is not stable")
	}
	if name == EntryName("linear", "https://evil.example/mcp") || name == EntryName("other", "https://mcp.linear.app/mcp") {
		t.Error("two logins share a name")
	}
	if long := EntryName(strings.Repeat("a", 300), "https://x"); len(long) != maxEntryName {
		t.Errorf("long name has %d bytes", len(long))
	}
}

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://mcp.linear.app/mcp":  true,
		"http://127.0.0.1:8080/mcp":   true,
		"http://[::1]:8080/mcp":       true,
		"http://localhost/mcp":        true,
		"http://mcp.linear.app/mcp":   false,
		"http://localhost.evil.com/":  false,
		"file:///etc/passwd":          false,
		"javascript:alert(1)":         false,
		"x-apple.systempreferences:a": false,
		"https:///mcp":                false,
		"":                            false,
	} {
		if err := CheckURL(raw); (err == nil) != ok {
			t.Errorf("CheckURL(%q) = %v", raw, err)
		}
	}
}

func testCredential(tokenURL string) credential {
	return credential{ClientID: "id", TokenURL: tokenURL, Resource: "https://mcp.example/mcp", RefreshToken: "old-refresh"}
}

func TestExchange(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		body          string
		wantToken     string
		wantRotated   string
		loginRequired bool
		wantError     string
	}{
		{name: "rotated", status: 200, body: `{"access_token":"a","refresh_token":"new","expires_in":60}`, wantToken: "a", wantRotated: "new"},
		{name: "same refresh token", status: 200, body: `{"access_token":"a","refresh_token":"old-refresh"}`, wantToken: "a"},
		{name: "no refresh token", status: 200, body: `{"access_token":"a"}`, wantToken: "a"},
		{name: "revoked", status: 400, body: `{"error":"invalid_grant"}`, loginRequired: true},
		{name: "revoked at GitHub", status: 200, body: `{"error":"bad_refresh_token"}`, loginRequired: true},
		{name: "revoked at Slack", status: 200, body: `{"ok":false,"error":"invalid_refresh_token"}`, loginRequired: true},
		{name: "unavailable", status: 503, body: `echo old-refresh`, wantError: "503"},
		{name: "not JSON", status: 200, body: `echo old-refresh`, wantError: "invalid response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.FormValue("grant_type") != "refresh_token" || r.FormValue("refresh_token") != "old-refresh" || r.FormValue("resource") != "https://mcp.example/mcp" {
					t.Errorf("request form = %v", r.Form)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			res := exchange(t.Context(), testCredential(srv.URL))
			rotated := ""
			if res.Rotated != nil {
				rotated = res.Rotated.RefreshToken
			}
			if res.Token.Value != tt.wantToken || rotated != tt.wantRotated || res.LoginRequired != tt.loginRequired {
				t.Errorf("result = %+v", res)
			}
			if (res.Error != "") != (tt.wantError != "") || !strings.Contains(res.Error, tt.wantError) {
				t.Errorf("error = %q, want %q", res.Error, tt.wantError)
			}
			if strings.Contains(res.Error, "old-refresh") {
				t.Errorf("the error repeats the refresh token: %q", res.Error)
			}
		})
	}
}

func TestExchangeWithoutRefreshToken(t *testing.T) {
	for _, tt := range []struct {
		name          string
		token         accessToken
		loginRequired bool
	}{
		{"never expires", accessToken{Value: "a"}, false},
		{"still valid", accessToken{Value: "a", Expiry: time.Now().Add(time.Hour)}, false},
		{"expired", accessToken{Value: "a", Expiry: time.Now().Add(-time.Hour)}, true},
		{"empty", accessToken{}, true},
	} {
		res := exchange(t.Context(), credential{ClientID: "id", TokenURL: "https://unused.invalid", Token: tt.token})
		if res.LoginRequired != tt.loginRequired || !tt.loginRequired && res.Token != tt.token || res.Rotated != nil {
			t.Errorf("%s: %+v", tt.name, res)
		}
	}
}

func TestExchangeDoesNotFollowRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the refresh token was sent to the redirect target")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	if res := exchange(t.Context(), testCredential(srv.URL)); res.Error == "" {
		t.Errorf("result = %+v", res)
	}
	if res := exchange(t.Context(), testCredential("http://mcp.example/token")); !strings.Contains(res.Error, "https") {
		t.Errorf("plain http: %+v", res)
	}
}

func TestCallback(t *testing.T) {
	get := func(cb *callback, q url.Values) string {
		resp, err := http.Get(cb.url + "?" + q.Encode())
		if err != nil {
			t.Error(err)
			return ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	for _, refused := range []bool{false, true} {
		cb, err := listenForCallback("")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		res, err := cb.wait(t.Context(), "right", func() error {
			go func() {
				defer close(done)
				if got := get(cb, url.Values{"state": {"wrong"}, "code": {"injected"}}); !strings.Contains(got, "does not belong") {
					t.Errorf("wrong state answered %q", got)
				}
				q := url.Values{"state": {"right"}, "code": {"good"}, "iss": {"https://issuer"}}
				if refused {
					q = url.Values{"state": {"right"}, "error": {"access_denied"}}
				}
				get(cb, q)
			}()
			return nil
		})
		<-done
		cb.close()
		if refused {
			if err == nil || !strings.Contains(err.Error(), "access_denied") {
				t.Errorf("refused login returned %v", err)
			}
		} else if err != nil || res.Code != "good" || res.Iss != "https://issuer" {
			t.Errorf("result = %+v, %v", res, err)
		}
	}
}

func TestHandler(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var cache TokenCache
	var calls int
	next := refreshResult{}
	var nextErr error
	var remembered []string
	h := NewHandler("linear", "entry", slog.New(slog.DiscardHandler), func(tok string) { remembered = append(remembered, tok) }, &cache)
	h.refresh = func(context.Context, string) (refreshResult, error) {
		calls++
		return next, nextErr
	}
	token := func() (string, error) {
		ts, err := h.TokenSource(t.Context())
		if err != nil {
			return "", err
		}
		tok, err := ts.Token()
		return tok.AccessToken, err
	}
	answer := func(status int, sent, challenge string) error {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+sent)
		resp := &http.Response{StatusCode: status, Header: http.Header{"Www-Authenticate": {challenge}}, Body: http.NoBody}
		return h.Authorize(t.Context(), req, resp)
	}
	check := func(step string, wantToken string, wantCalls int) {
		t.Helper()
		if got, err := token(); got != wantToken || err != nil || calls != wantCalls {
			t.Fatalf("%s: token %q, %v after %d refreshes, want %q after %d", step, got, err, calls, wantToken, wantCalls)
		}
	}

	// While connecting, a missing login is looked up once.
	nextErr = ErrLoginRequired
	for range 2 {
		if _, err := token(); !errors.Is(err, ErrLoginRequired) || !strings.Contains(err.Error(), "mcpgw auth login linear") {
			t.Fatalf("missing login: %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("missing login was looked up %d times", calls)
	}

	h.loginErr, calls, nextErr = nil, 0, nil
	h.Connected()
	next.Token = accessToken{Value: "first", Expiry: time.Now().Add(time.Hour)}
	check("first use", "first", 1)
	check("still valid", "first", 1)
	h.token.Expiry = time.Now().Add(expiryMargin / 2)
	next.Token.Value = "second"
	check("about to expire", "second", 2)

	next.Token.Value = "third"
	if err := answer(http.StatusUnauthorized, "first", ""); err != nil {
		t.Fatal(err)
	}
	check("a request sent before the last refresh", "second", 2)
	if err := answer(http.StatusUnauthorized, "second", ""); err != nil {
		t.Fatal(err)
	}
	check("rejected token", "third", 3)

	if err := answer(http.StatusForbidden, "third", `Bearer error="insufficient_scope"`); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("insufficient scope: %v", err)
	}
	if err := answer(http.StatusForbidden, "third", ""); err != nil {
		t.Fatalf("plain 403: %v", err)
	}

	// A connected session finds the new login by itself.
	nextErr = ErrLoginRequired
	if err := answer(http.StatusUnauthorized, "third", ""); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("revoked login: %v", err)
	}
	nextErr, next.Token.Value = nil, "fourth"
	if err := answer(http.StatusUnauthorized, "third", ""); err != nil {
		t.Fatalf("after a new login: %v", err)
	}
	check("after a new login", "fourth", 5)
	if got := strings.Join(remembered, " "); got != "first second third fourth" {
		t.Fatalf("tokens given to the redactor: %s", got)
	}

	reconnect := func() {
		refresh := h.refresh
		remembered = nil
		h = NewHandler("linear", "entry", h.logger, h.remember, &cache)
		h.refresh = refresh
	}
	reconnect()
	check("new session", "fourth", 5)
	if len(remembered) != 1 {
		t.Fatal("the redactor of the new session does not know the cached token")
	}

	// A login or a logout, even in another process, must reach the next session.
	unlock, err := lockChangedLogin(t.Context(), "entry")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	next.Token.Value = "fifth"
	reconnect()
	check("session after a login", "fifth", 6)

	// A cached token does not make a session count as connected.
	reconnect()
	nextErr = ErrLoginRequired
	for range 2 {
		if err := answer(http.StatusUnauthorized, "fifth", ""); !errors.Is(err, ErrLoginRequired) {
			t.Fatalf("revoked login: %v", err)
		}
	}
	if calls != 7 {
		t.Fatalf("a revoked login was looked up %d times while connecting", calls-6)
	}
	nextErr, next.Token.Value = nil, "sixth"
	reconnect()
	check("a rejected token is not cached", "sixth", 8)

	// A login that ends during a refresh makes the refreshed token stale.
	h.refresh = func(ctx context.Context, entry string) (refreshResult, error) {
		unlock, err := lockChangedLogin(ctx, entry)
		if err == nil {
			unlock()
		}
		return refreshResult{Token: accessToken{Value: "old"}}, err
	}
	if err := answer(http.StatusUnauthorized, "sixth", ""); err != nil {
		t.Fatal(err)
	}
	if tok := cache.load("entry"); tok.Value != "" {
		t.Fatalf("cached %q, which can belong to the previous login", tok.Value)
	}
}
