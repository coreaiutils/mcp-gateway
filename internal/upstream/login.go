package upstream

import (
	"context"
	"fmt"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
)

// LoginEntry returns the opq entry that holds the login of a server.
func LoginEntry(ctx context.Context, server string, cfg manifest.UpstreamServer, resolver SecretResolver) (string, error) {
	endpoint, _, _, err := buildHTTPEndpoint(ctx, cfg, resolver)
	if err != nil {
		return "", err
	}
	return oauth.EntryName(server, endpoint), nil
}

// Login signs in to a server and stores the login. clientSecret is used when the manifest has
// no auth.client_secret.
func Login(ctx context.Context, server string, cfg manifest.UpstreamServer, resolver SecretResolver, clientSecret string, openBrowser func(url string) error) (oauth.LoginResult, error) {
	endpoint, client, secrets, err := buildHTTPEndpoint(ctx, cfg, resolver)
	if err != nil {
		return oauth.LoginResult{}, err
	}
	if cfg.Auth.ClientSecret != "" {
		if clientSecret, err = resolver.ResolveString(ctx, cfg.Auth.ClientSecret); err != nil {
			return oauth.LoginResult{}, fmt.Errorf("resolve client_secret: %w", err)
		}
	}
	secrets.Remember(clientSecret)
	res, err := oauth.Login(ctx, oauth.LoginOptions{
		Entry:        oauth.EntryName(server, endpoint),
		Endpoint:     endpoint,
		Client:       client,
		ClientID:     cfg.Auth.ClientID,
		ClientSecret: clientSecret,
		RedirectURL:  cfg.Auth.RedirectURL,
		Scopes:       cfg.Auth.Scopes,
		OpenBrowser:  openBrowser,
	})
	return res, scrubError(err, secrets)
}
