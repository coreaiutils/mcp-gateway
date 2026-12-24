package oauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// expiryMargin renews a token before it can expire on the way to the server.
const expiryMargin = time.Minute

// TokenCache keeps access tokens in memory, so that a new session does not start with a refresh,
// which takes seconds. The zero value is ready to use.
type TokenCache struct {
	entries sync.Map // Entry name to cachedToken.
}

type cachedToken struct {
	accessToken
	loginChanged time.Time
}

// load returns no token if there was a login or a logout after the token was requested.
func (c *TokenCache) load(entry string) accessToken {
	v, ok := c.entries.Load(entry)
	if !ok {
		return accessToken{}
	}
	cached := v.(cachedToken)
	if !cached.loginChanged.Equal(loginChanged(entry)) {
		c.entries.Delete(entry)
		return accessToken{}
	}
	return cached.accessToken
}

// Handler supplies the access tokens of one upstream session. It implements auth.OAuthHandler
// from the MCP SDK, and never starts a login.
type Handler struct {
	server   string
	entry    string
	logger   *slog.Logger
	remember func(token string)
	refresh  func(ctx context.Context, entry string) (refreshResult, error)
	cache    *TokenCache

	mu    sync.Mutex
	token accessToken
	// loginErr stops further attempts while the session is connecting, since each one starts
	// processes. A connected session tries again, and so picks up a new login.
	loginErr  error
	connected bool
}

// NewHandler returns a Handler for the login stored under entry, which starts with the token in
// cache. It calls remember with every access token before using it, so that the caller can redact
// them.
func NewHandler(server, entry string, logger *slog.Logger, remember func(token string), cache *TokenCache) *Handler {
	h := &Handler{server: server, entry: entry, logger: logger, remember: remember, refresh: refresh, cache: cache, token: cache.load(entry)}
	if h.token.Value != "" {
		remember(h.token.Value)
	}
	return h
}

// Connected tells h that its session is established.
func (h *Handler) Connected() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.connected = true
}

// TokenSource returns the current access token, renewed if it is about to expire.
func (h *Handler) TokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.token.Value == "" || !h.token.Expiry.IsZero() && time.Until(h.token.Expiry) < expiryMargin {
		if err := h.renew(ctx); err != nil {
			return nil, err
		}
	}
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: h.token.Value}), nil
}

// Authorize renews a token that the server rejected.
func (h *Handler) Authorize(ctx context.Context, req *http.Request, resp *http.Response) error {
	challenge := strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		if strings.Contains(challenge, "insufficient_scope") {
			return h.loginError("the server asks for more permissions")
		}
		return nil // The SDK repeats the request and reports the answer.
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if req.Header.Get("Authorization") != "Bearer "+h.token.Value {
		return nil // Another request has renewed it.
	}
	rejected := h.token.Value
	if err := h.renew(ctx); err != nil {
		return err
	}
	if h.token.Value == rejected {
		return h.loginError("the server rejected the stored login")
	}
	return nil
}

func (h *Handler) renew(ctx context.Context) error {
	if h.loginErr != nil {
		return h.loginErr
	}
	changed := loginChanged(h.entry) // Read first: a login during the refresh must win.
	res, err := h.refresh(ctx, h.entry)
	if err != nil {
		if errors.Is(err, ErrLoginRequired) {
			h.cache.entries.Delete(h.entry)
			err = h.loginError("no valid login")
			if !h.connected {
				h.loginErr = err
			}
		}
		return err
	}
	if res.Warning != "" {
		h.logger.Warn("oauth refresh", "server", h.server, "warning", res.Warning)
	}
	h.remember(res.Token.Value)
	h.token = res.Token
	h.cache.entries.Store(h.entry, cachedToken{res.Token, changed})
	return nil
}

func (h *Handler) loginError(reason string) error {
	return fmt.Errorf("%w: %s; run `mcpgw auth login %s`", ErrLoginRequired, reason, h.server)
}

// LoginHint explains the 401 of a server that the manifest declares without credentials. It
// implements auth.OAuthHandler from the MCP SDK.
type LoginHint struct {
	Server string
}

// TokenSource returns no token.
func (LoginHint) TokenSource(context.Context) (oauth2.TokenSource, error) { return nil, nil }

// Authorize fails with the manifest change that the server needs, if it supports a login.
func (l LoginHint) Authorize(_ context.Context, _ *http.Request, resp *http.Response) error {
	_ = resp.Body.Close()
	challenge := strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, "resource_metadata") {
		return nil // The SDK repeats the request and reports the answer.
	}
	return fmt.Errorf("%w: the server uses OAuth; add `auth: {type: oauth2, grant: authorization_code}` to %s in the manifest, then run `mcpgw auth login %s`",
		ErrLoginRequired, l.Server, l.Server)
}
