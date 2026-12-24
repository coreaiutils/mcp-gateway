# internal/oauth

## Overview
`internal/oauth` signs in to remote MCP servers with the OAuth 2.1 authorization code flow and renews their access tokens. The MCP SDK implements discovery, client registration, and PKCE; this package adds the browser callback, the storage in opq, and the refresh.

The gateway never holds a refresh token. Each refresh runs two helper processes:

```text
gateway -> mcpgw auth refresh -> opq exec -> mcpgw auth exchange -> token endpoint
```

`exchange` receives the stored login from opq in its environment and calls the token endpoint. `refresh` saves a rotated refresh token with `opq set`, because opq removes its own settings from the environment of the programs it runs, and returns the access token to the gateway.

## Interface
- `[login.go:Login]` — Runs the browser flow with a new client registration or with an app that the user created, checks the token with `tools/list`, and stores the login. Used only by `mcpgw auth login`.
- `[handler.go:Handler]` — `auth.OAuthHandler` for one upstream session. It renews the access token one minute before it expires or when the server rejects it, and never starts a login.
- `[handler.go:TokenCache]` — Access tokens in memory, shared by the successive sessions of one gateway.
- `[handler.go:LoginHint]` — `auth.OAuthHandler` for servers declared without credentials. It turns their 401 into the manifest change they need.
- `[refresh.go:RunRefresh]` & `[refresh.go:RunExchange]` — The two helpers.
- `[store.go:EntryName]`, `[store.go:Stored]` & `[store.go:Delete]` — Name, look up, and remove the opq entry.
- `[store.go:CheckURL]` — Rejects addresses that are neither `https` nor loopback `http`.
- `[store.go:ErrLoginRequired]` — No login is stored, or the server no longer accepts it.

## Invariants
- The entry name contains a hash of the endpoint, so changing the URL in the manifest cannot send a token to another address.
- One process at a time uses a refresh token (`flock` on `~/.mcp_gateway/<entry>.lock`). Servers that rotate refresh tokens revoke the login when one is used twice.
- A login or a logout sets the modification time of the lock file, also when another process runs it. `TokenCache` drops a token requested before that time, so a new session never uses the previous login.
- `refresh` runs in its own session and ignores the caller's cancellation, because stopping between the token request and the save would lose the new refresh token.
- Token values stay out of arguments, stdout, logs, and errors. The helpers return results over a pipe and a private Unix socket, since opq redacts the output of the programs it runs.
- When the server issues no refresh token, the entry holds the access token, and `exchange` returns it until it expires. If the server rejects it, the user must sign in again.
- The token request does not follow redirects.
- The browser callback ignores requests whose `state` does not belong to the current login.

## Side Effects
- Runs `opq list`, `opq set`, `opq delete`, and `opq exec`, and starts the current executable as a helper.
- Creates lock files in `~/.mcp_gateway` and a temporary directory for the socket.
- During a login, listens on a free port of `127.0.0.1`, or on the loopback address in `redirect_url`.

## Verification
- Run: `go test -race -count=1 ./internal/oauth`
- Run: `go test -count=1 -run OAuth ./cmd/mcpgw`
