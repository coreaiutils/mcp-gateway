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

// Handler supplies the access tokens of one upstream session. It implements auth.OAuthHandler
// from the MCP SDK, and never starts a login.
type Handler struct {
	server   string
	entry    string
	logger   *slog.Logger
	remember func(token string)
	refresh  func(ctx context.Context, entry string) (refreshResult, error)

	mu    sync.Mutex
	token accessToken
	// loginErr stops further attempts while the session is connecting, since each one starts
	// processes. A connected session tries again, and so picks up a new login.
	loginErr error
}

// NewHandler returns a Handler for the login stored under entry. It calls remember with every
// access token before using it, so that the caller can redact them.
func NewHandler(server, entry string, logger *slog.Logger, remember func(token string)) *Handler {
	return &Handler{server: server, entry: entry, logger: logger, remember: remember, refresh: refresh}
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
	return h.renew(ctx)
}

func (h *Handler) renew(ctx context.Context) error {
	if h.loginErr != nil {
		return h.loginErr
	}
	res, err := h.refresh(ctx, h.entry)
	if err != nil {
		if errors.Is(err, ErrLoginRequired) {
			err = h.loginError("no valid login")
			if h.token.Value == "" {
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
	return nil
}

func (h *Handler) loginError(reason string) error {
	return fmt.Errorf("%w: %s; run `mcpgw auth login %s`", ErrLoginRequired, reason, h.server)
}
