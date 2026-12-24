package oauth

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// A refresh uses two helper processes, so that the gateway never holds the refresh token:
//
//	gateway -> mcpgw auth refresh -> opq exec -> mcpgw auth exchange
//
// "exchange" gets the credential from opq in its environment and calls the token endpoint.
// It cannot save a rotated token itself, because opq removes its own settings from the
// environment of the programs it runs. "refresh" does that, and returns the access token.
const (
	credentialEnv = "MCPGW_OAUTH_CREDENTIAL"
	// resultFD is where "refresh" writes its result. Stdout would make the access token easy
	// to print by accident.
	resultFD = 3
	// resultFDEnv tells "refresh" that the caller opened resultFD. Without it, the descriptor
	// can belong to the Go runtime.
	resultFDEnv     = "MCPGW_OAUTH_RESULT_FD"
	refreshTimeout  = 45 * time.Second
	exchangeTimeout = 20 * time.Second
)

type accessToken struct {
	Value  string    `json:"value"`
	Expiry time.Time `json:"expiry,omitzero"`
}

type refreshResult struct {
	Token         accessToken `json:"token"`
	Rotated       *credential `json:"rotated,omitempty"` // Set only between the two helpers.
	Error         string      `json:"error,omitempty"`
	LoginRequired bool        `json:"login_required,omitzero"`
	Warning       string      `json:"warning,omitempty"`
}

func (r refreshResult) err() error {
	if r.LoginRequired {
		return ErrLoginRequired
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

// refresh runs "mcpgw auth refresh". The helper outlives ctx on purpose: stopping it between
// the token request and the save would lose a rotated refresh token.
func refresh(ctx context.Context, entry string) (refreshResult, error) {
	type outcome struct {
		res refreshResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := runRefreshHelper(entry)
		done <- outcome{res, err}
	}()
	select {
	case <-ctx.Done():
		return refreshResult{}, ctx.Err()
	case out := <-done:
		return out.res, cmp.Or(out.err, out.res.err())
	}
}

func runRefreshHelper(entry string) (res refreshResult, err error) {
	exe, err := os.Executable()
	if err != nil {
		return res, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return res, err
	}
	defer r.Close()
	cmd := exec.Command(exe, "auth", "refresh", entry)
	cmd.ExtraFiles = []*os.File{w} // Becomes resultFD.
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", resultFDEnv, resultFD))
	// A Ctrl-C in the terminal must not reach the helper.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = cmd.Start()
	_ = w.Close()
	if err != nil {
		return res, fmt.Errorf("oauth: start refresh: %w", err)
	}
	readErr := json.UnmarshalRead(r, &res)
	if err := cmd.Wait(); err != nil {
		return res, fmt.Errorf("oauth: refresh helper: %w", err)
	}
	if readErr != nil {
		return res, errors.New("oauth: refresh helper returned no result")
	}
	return res, nil
}

// RunRefresh implements "mcpgw auth refresh".
func RunRefresh(entry string) error {
	if os.Getenv(resultFDEnv) == "" {
		return errors.New("this command is internal to mcpgw")
	}
	_ = os.Unsetenv(resultFDEnv)
	syscall.CloseOnExec(resultFD)
	out := os.NewFile(resultFD, "result")
	defer out.Close()

	ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
	defer cancel()
	res, err := refreshStored(ctx, entry)
	if err != nil {
		res = refreshResult{Error: err.Error(), LoginRequired: errors.Is(err, ErrLoginRequired)}
	}
	return json.MarshalWrite(out, res)
}

func refreshStored(ctx context.Context, entry string) (refreshResult, error) {
	unlock, err := lockEntry(ctx, entry)
	if err != nil {
		return refreshResult{}, err
	}
	defer unlock()

	res, err := exchangeThroughOPQ(ctx, entry)
	if err != nil {
		if ok, listErr := Stored(ctx, entry); listErr == nil && !ok {
			err = ErrLoginRequired
		}
		return refreshResult{}, err
	}
	if res.Rotated != nil {
		if err := store(context.WithoutCancel(ctx), entry, *res.Rotated); err != nil {
			res.Warning = "the renewed login was not saved, so a new login may be needed soon: " + err.Error()
		}
		res.Rotated = nil
	}
	return res, nil
}

// exchangeThroughOPQ receives the result over a private socket. opq redacts the output of the
// programs it runs, which could corrupt a token that shares a fragment with the credential.
func exchangeThroughOPQ(ctx context.Context, entry string) (refreshResult, error) {
	exe, err := os.Executable()
	if err != nil {
		return refreshResult{}, err
	}
	dir, err := os.MkdirTemp("", "mcpgw-oauth-")
	if err != nil {
		return refreshResult{}, err
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return refreshResult{}, err
	}
	defer ln.Close()

	var res refreshResult
	received := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			err = json.UnmarshalRead(conn, &res)
			_ = conn.Close()
		}
		received <- err
	}()

	cmd := exec.CommandContext(ctx, "opq", "exec", "-e", credentialEnv+"="+entry, "--", exe, "auth", "exchange", sock)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return refreshResult{}, errors.New("oauth: opq is not in PATH; install it from https://github.com/coreaiutils/opq")
		}
		return refreshResult{}, fmt.Errorf("oauth: opq exec: %w: %s", err, strings.TrimSpace(output.String()))
	}
	// The helper succeeds only after it has written the whole result.
	if err := <-received; err != nil {
		return refreshResult{}, fmt.Errorf("oauth: read the refresh result: %w", err)
	}
	return res, nil
}

// RunExchange implements "mcpgw auth exchange".
func RunExchange(sock string) error {
	raw, ok := os.LookupEnv(credentialEnv)
	if !ok {
		return errors.New("this command is internal to mcpgw")
	}
	_ = os.Unsetenv(credentialEnv)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return err
	}
	defer conn.Close()

	var cred credential
	if err := json.Unmarshal([]byte(raw), &cred); err != nil {
		return json.MarshalWrite(conn, refreshResult{LoginRequired: true})
	}
	ctx, cancel := context.WithTimeout(context.Background(), exchangeTimeout)
	defer cancel()
	return json.MarshalWrite(conn, exchange(ctx, cred))
}

func exchange(ctx context.Context, cred credential) refreshResult {
	if cred.RefreshToken == "" {
		if cred.Token.Value == "" || !cred.Token.Expiry.IsZero() && time.Now().After(cred.Token.Expiry) {
			return refreshResult{LoginRequired: true}
		}
		return refreshResult{Token: cred.Token}
	}
	if err := CheckURL(cred.TokenURL); err != nil {
		return refreshResult{Error: err.Error()}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // The body carries the refresh token.
	}}
	params := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {cred.RefreshToken}}
	if cred.Resource != "" {
		params.Set("resource", cred.Resource)
	}
	// oauth2.Config cannot send "resource" on a refresh, which the MCP specification requires.
	// This type posts any grant.
	conf := clientcredentials.Config{
		ClientID:       cred.ClientID,
		ClientSecret:   cred.ClientSecret,
		TokenURL:       cred.TokenURL,
		AuthStyle:      cred.AuthStyle,
		EndpointParams: params,
	}
	tok, err := conf.Token(context.WithValue(ctx, oauth2.HTTPClient, client))
	if err != nil {
		return tokenFailure(err)
	}
	res := refreshResult{Token: accessToken{Value: tok.AccessToken, Expiry: tok.Expiry}}
	if tok.RefreshToken != "" && tok.RefreshToken != cred.RefreshToken {
		cred.RefreshToken = tok.RefreshToken
		res.Rotated = &cred
	}
	return res
}

// tokenFailure leaves the response body out, because it can repeat the request.
func tokenFailure(err error) refreshResult {
	rerr, ok := errors.AsType[*oauth2.RetrieveError](err)
	if !ok {
		if _, isURL := errors.AsType[*url.Error](err); isURL {
			return refreshResult{Error: "oauth: token endpoint: " + err.Error()}
		}
		return refreshResult{Error: "oauth: the token endpoint sent an invalid response"}
	}
	switch rerr.ErrorCode {
	case "invalid_grant", "invalid_client", "unauthorized_client",
		"bad_refresh_token", "incorrect_client_credentials", // GitHub
		"invalid_refresh_token", "token_revoked", "invalid_client_id", "bad_client_secret": // Slack
		return refreshResult{LoginRequired: true}
	}
	return refreshResult{Error: fmt.Sprintf("oauth: token endpoint answered %s %s", rerr.Response.Status, rerr.ErrorCode)}
}
