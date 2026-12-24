package oauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/oauth2"
)

const (
	loginTimeout = 5 * time.Minute
	callbackPath = "/callback"
)

// LoginOptions describes the server to sign in to.
type LoginOptions struct {
	Entry    string
	Endpoint string
	// Client sends the MCP requests, with the headers that the manifest declares.
	Client *http.Client
	// ClientID identifies an app that the user created on the server. If it is empty, Login
	// registers a new client.
	ClientID     string
	ClientSecret string
	// RedirectURL is the callback registered for ClientID. The default is a free port.
	RedirectURL string
	// Scopes replaces the scopes that the server suggests.
	Scopes []string
	// OpenBrowser shows the authorization page to the user.
	OpenBrowser func(url string) error
}

// LoginResult describes a new login.
type LoginResult struct {
	Tools int // Number of tools that the server offers.
	// Expiry is set only when the server gave no way to renew the login.
	Expiry time.Time
}

// Login runs the authorization code flow, checks that the server accepts the token, and stores
// the login.
func Login(ctx context.Context, opts LoginOptions) (res LoginResult, err error) {
	if err := CheckURL(opts.Endpoint); err != nil {
		return res, err
	}
	// A broken opq should be reported before the user approves anything.
	if _, err := Stored(ctx, opts.Entry); err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()

	cb, err := listenForCallback(opts.RedirectURL)
	if err != nil {
		return res, err
	}
	defer cb.close()

	var cred credential
	config := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:         cb.url,
		RequestRefreshToken: true,
		AuthorizationCodeFetcher: func(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			// The address comes from the server, and the system opener accepts any scheme.
			if err := CheckURL(args.URL); err != nil {
				return nil, err
			}
			u, err := url.Parse(args.URL)
			if err != nil {
				return nil, err
			}
			cred.Resource = u.Query().Get("resource")
			return cb.wait(ctx, u.Query().Get("state"), func() error { return opts.OpenBrowser(args.URL) })
		},
		NewTokenSource: func(_ context.Context, cfg *oauth2.Config, tok *oauth2.Token) (oauth2.TokenSource, error) {
			cred.ClientID, cred.ClientSecret = cfg.ClientID, cfg.ClientSecret
			cred.TokenURL, cred.AuthStyle = cfg.Endpoint.TokenURL, cfg.Endpoint.AuthStyle
			cred.RefreshToken = tok.RefreshToken
			if tok.RefreshToken == "" {
				cred.Token = accessToken{Value: tok.AccessToken, Expiry: tok.Expiry}
			}
			return oauth2.StaticTokenSource(tok), nil
		},
	}
	if opts.ClientID != "" {
		config.PreregisteredClient = &oauthex.ClientCredentials{ClientID: opts.ClientID}
		if opts.ClientSecret != "" {
			config.PreregisteredClient.ClientSecretAuth = &oauthex.ClientSecretAuth{ClientSecret: opts.ClientSecret}
		}
	} else {
		config.DynamicClientRegistrationConfig = &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:    "mcpgw",
				ClientURI:     "https://github.com/coreaiutils/mcp-gateway",
				RedirectURIs:  []string{cb.url},
				GrantTypes:    []string{"authorization_code", "refresh_token"},
				ResponseTypes: []string{"code"},
			},
		}
	}
	if len(opts.Scopes) > 0 {
		config.ScopeFilter = func([]string) []string { return opts.Scopes }
	}
	handler, err := auth.NewAuthorizationCodeHandler(config)
	if err != nil {
		return res, err
	}

	tools, err := countTools(ctx, opts, handler)
	switch {
	case err != nil:
		return res, err
	case cred.TokenURL == "":
		return res, errors.New("oauth: the server answered without asking for a login")
	}
	if err := CheckURL(cred.TokenURL); err != nil {
		return res, err
	}
	unlock, err := lockChangedLogin(ctx, opts.Entry)
	if err != nil {
		return res, err
	}
	defer unlock()
	return LoginResult{Tools: tools, Expiry: cred.Token.Expiry}, store(ctx, opts.Entry, cred)
}

func countTools(ctx context.Context, opts LoginOptions, handler auth.OAuthHandler) (int, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "mcpgw", Version: "login"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             opts.Endpoint,
		HTTPClient:           opts.Client,
		OAuthHandler:         handler,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return 0, err
	}
	defer session.Close()
	count := 0
	for _, err := range session.Tools(ctx, nil) {
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// callback receives the browser redirect on a loopback port.
type callback struct {
	url      string
	srv      *http.Server
	requests chan callbackRequest
}

type callbackRequest struct {
	query url.Values
	reply chan string
}

// listenForCallback listens on redirectURL, or on a free port if it is empty.
func listenForCallback(redirectURL string) (*callback, error) {
	addr, path := "127.0.0.1:0", callbackPath
	if redirectURL != "" {
		u, err := url.Parse(redirectURL)
		if err != nil {
			return nil, err
		}
		addr, path = u.Host, cmp.Or(u.Path, "/")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("oauth: listen for the browser: %w", err)
	}
	cb := &callback{
		url:      cmp.Or(redirectURL, "http://"+ln.Addr().String()+callbackPath),
		requests: make(chan callbackRequest),
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		req := callbackRequest{query: r.URL.Query(), reply: make(chan string, 1)}
		select {
		case cb.requests <- req:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintln(w, <-req.reply)
		case <-r.Context().Done():
		}
	})
	cb.srv = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = cb.srv.Serve(ln) }()
	return cb, nil
}

func (cb *callback) wait(ctx context.Context, state string, open func() error) (*auth.AuthorizationResult, error) {
	if err := open(); err != nil {
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("oauth: no answer from the browser: %w", ctx.Err())
		case req := <-cb.requests:
			q := req.query
			if q.Get("state") != state {
				// Any page can reach this port. Keep waiting for the real answer.
				req.reply <- "mcpgw: this request does not belong to the current login."
				continue
			}
			if code := q.Get("error"); code != "" {
				req.reply <- "mcpgw: the login was refused. See the terminal."
				return nil, fmt.Errorf("oauth: the server refused the login: %q %q", code, q.Get("error_description"))
			}
			req.reply <- "mcpgw: approved. Return to the terminal; you can close this tab."
			return &auth.AuthorizationResult{Code: q.Get("code"), State: state, Iss: q.Get("iss")}, nil
		}
	}
}

func (cb *callback) close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = cb.srv.Shutdown(ctx)
}
