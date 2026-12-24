package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"slices"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
)

// AuthCmd groups the commands that manage OAuth logins.
type AuthCmd struct {
	Login  AuthLoginCmd  `cmd:"" help:"Open the browser to sign in to a server, and store the login in opq."`
	Status AuthStatusCmd `cmd:"" help:"List the servers that use a login, and whether one is stored."`
	Logout AuthLogoutCmd `cmd:"" help:"Remove a stored login from opq."`

	Refresh  AuthRefreshCmd  `cmd:"" hidden:""`
	Exchange AuthExchangeCmd `cmd:"" hidden:""`
}

// AuthLoginCmd signs in to one server.
type AuthLoginCmd struct {
	Server   string `arg:"" help:"Server name in the manifest."`
	Manifest string `short:"m" help:"Path to gateway_manifest.yaml (defaults to ~/.mcp_gateway/gateway_manifest.yaml)."`
}

func (c *AuthLoginCmd) Run(app *AppContext) error {
	srv, err := loginServer(app, c.Manifest, c.Server)
	if err != nil {
		return err
	}
	tools, err := upstream.Login(app.Ctx, c.Server, *srv, policy.NewSecretResolver(), openBrowser)
	if err != nil {
		return err
	}
	fmt.Printf("logged in to %s, %d tools available\n", c.Server, tools)
	return nil
}

// AuthStatusCmd lists stored logins.
type AuthStatusCmd struct {
	Manifest string `short:"m" help:"Path to gateway_manifest.yaml (defaults to ~/.mcp_gateway/gateway_manifest.yaml)."`
}

func (c *AuthStatusCmd) Run(app *AppContext) error {
	m, _, err := loadManifestForCommand(c.Manifest, app.Logger)
	if err != nil {
		return err
	}
	found := false
	for _, name := range slices.Sorted(maps.Keys(m.UpstreamServers)) {
		srv := m.UpstreamServers[name]
		if !srv.UsesLogin() {
			continue
		}
		found = true
		entry, err := upstream.LoginEntry(app.Ctx, name, *srv, policy.NewSecretResolver())
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		stored, err := oauth.Stored(app.Ctx, entry)
		if err != nil {
			return err
		}
		if stored {
			fmt.Printf("%s: login stored in opq as %s\n", name, entry)
		} else {
			fmt.Printf("%s: no login, run `mcpgw auth login %s`\n", name, name)
		}
	}
	if !found {
		fmt.Println("no server in the manifest uses a login")
	}
	return nil
}

// AuthLogoutCmd removes one stored login.
type AuthLogoutCmd struct {
	Server   string `arg:"" help:"Server name in the manifest."`
	Manifest string `short:"m" help:"Path to gateway_manifest.yaml (defaults to ~/.mcp_gateway/gateway_manifest.yaml)."`
}

func (c *AuthLogoutCmd) Run(app *AppContext) error {
	srv, err := loginServer(app, c.Manifest, c.Server)
	if err != nil {
		return err
	}
	entry, err := upstream.LoginEntry(app.Ctx, c.Server, *srv, policy.NewSecretResolver())
	if err != nil {
		return err
	}
	switch err := oauth.Delete(app.Ctx, entry); {
	case errors.Is(err, oauth.ErrLoginRequired):
		fmt.Printf("no login stored for %s\n", c.Server)
	case err != nil:
		return err
	default:
		fmt.Printf("removed the login of %s; open sessions keep their access token until it expires\n", c.Server)
	}
	return nil
}

// AuthRefreshCmd is the helper that the gateway starts to renew an access token.
type AuthRefreshCmd struct {
	Entry string `arg:""`
}

func (c *AuthRefreshCmd) Run(*AppContext) error { return oauth.RunRefresh(c.Entry) }

// AuthExchangeCmd is the helper that opq starts with the stored login in its environment.
type AuthExchangeCmd struct {
	Socket string `arg:""`
}

func (c *AuthExchangeCmd) Run(*AppContext) error { return oauth.RunExchange(c.Socket) }

func loginServer(app *AppContext, manifestPath, name string) (*manifest.UpstreamServer, error) {
	m, _, err := loadManifestForCommand(manifestPath, app.Logger)
	if err != nil {
		return nil, err
	}
	srv, ok := m.UpstreamServers[name]
	if !ok {
		return nil, fmt.Errorf("server %q is not in the manifest", name)
	}
	if !srv.UsesLogin() {
		return nil, fmt.Errorf("server %q does not use a login; set auth to {type: oauth2, grant: %s}", name, manifest.GrantAuthorizationCode)
	}
	return srv, nil
}

func openBrowser(url string) error {
	fmt.Fprintf(os.Stderr, "Approve the access in your browser. If it does not open, visit:\n%s\n", url)
	opener := "xdg-open"
	if runtime.GOOS == "darwin" {
		opener = "open"
	}
	// The user can still visit the printed address when no opener works.
	cmd := exec.Command(opener, url)
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
	return nil
}
