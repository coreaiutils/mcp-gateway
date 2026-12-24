package oauth

import (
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
	// Scopes replaces the scopes that the server suggests.
	Scopes []string
	// OpenBrowser shows the authorization page to the user.
	OpenBrowser func(url string) error
}

// Login runs the authorization code flow, checks that the server accepts the token, and stores
// the login. It returns the number of tools that the server offers.
func Login(ctx context.Context, opts LoginOptions) (tools int, err error) {
	if err := CheckURL(opts.Endpoint); err != nil {
		return 0, err
	}
	// A broken opq should be reported before the user approves anything.
	if _, err := Stored(ctx, opts.Entry); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()

	cb, err := listenForCallback()
	if err != nil {
		return 0, err
	}
	defer cb.close()

	var cred credential
	config := &auth.AuthorizationCodeHandlerConfig{
		RedirectURL:         cb.url,
		RequestRefreshToken: true,
		DynamicClientRegistrationConfig: &auth.DynamicClientRegistrationConfig{
			Metadata: &oauthex.ClientRegistrationMetadata{
				ClientName:    "mcpgw",
				ClientURI:     "https://github.com/coreaiutils/mcp-gateway",
				RedirectURIs:  []string{cb.url},
				GrantTypes:    []string{"authorization_code", "refresh_token"},
				ResponseTypes: []string{"code"},
			},
		},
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
			return oauth2.StaticTokenSource(tok), nil
		},
	}
	if len(opts.Scopes) > 0 {
		config.ScopeFilter = func([]string) []string { return opts.Scopes }
	}
	handler, err := auth.NewAuthorizationCodeHandler(config)
	if err != nil {
		return 0, err
	}

	tools, err = countTools(ctx, opts, handler)
	switch {
	case err != nil:
		return 0, err
	case cred.TokenURL == "":
		return 0, errors.New("oauth: the server answered without asking for a login")
	case cred.RefreshToken == "":
		return 0, errors.New("oauth: the server did not issue a refresh token, which mcpgw needs to keep the login")
	}
	if err := CheckURL(cred.TokenURL); err != nil {
		return 0, err
	}
	unlock, err := lockEntry(ctx, opts.Entry)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return tools, store(ctx, opts.Entry, cred)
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

func listenForCallback() (*callback, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	cb := &callback{url: "http://" + ln.Addr().String() + callbackPath, requests: make(chan callbackRequest)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(w http.ResponseWriter, r *http.Request) {
		req := callbackRequest{query: r.URL.Query(), reply: make(chan string, 1)}
		select {
		case cb.requests <- req:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = fmt.Fprintln(w, <-req.reply)
		case <-r.Context().Done():
		}
	})
	cb.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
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
