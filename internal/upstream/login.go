package upstream

import (
	"context"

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

// Login signs in to a server and stores the login. It returns the number of tools offered.
func Login(ctx context.Context, server string, cfg manifest.UpstreamServer, resolver SecretResolver, openBrowser func(url string) error) (int, error) {
	endpoint, client, secrets, err := buildHTTPEndpoint(ctx, cfg, resolver)
	if err != nil {
		return 0, err
	}
	tools, err := oauth.Login(ctx, oauth.LoginOptions{
		Entry:       oauth.EntryName(server, endpoint),
		Endpoint:    endpoint,
		Client:      client,
		Scopes:      cfg.Auth.Scopes,
		OpenBrowser: openBrowser,
	})
	return tools, scrubError(err, secrets)
}
