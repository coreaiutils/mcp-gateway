// Package oauth signs in to remote MCP servers with the OAuth 2.1 authorization code flow.
//
// The refresh token lives only in opq. The gateway receives access tokens from a helper
// process and keeps them in memory.
package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/oauth2"
)

const (
	entryPrefix = "mcpgw_oauth_"
	// maxEntryName is the longest name that opq accepts.
	maxEntryName = 128
	storeTimeout = 15 * time.Second
	lockPoll     = 50 * time.Millisecond
)

// ErrLoginRequired means that no usable login is stored for the server.
var ErrLoginRequired = errors.New("oauth: login required")

// credential is the value stored in opq: what a refresh needs, or else the access token.
type credential struct {
	ClientID     string           `json:"client_id"`
	ClientSecret string           `json:"client_secret,omitempty"`
	TokenURL     string           `json:"token_url"`
	AuthStyle    oauth2.AuthStyle `json:"auth_style,omitzero"`
	Resource     string           `json:"resource,omitempty"`
	RefreshToken string           `json:"refresh_token,omitempty"`
	// Token is set only when the server issued no refresh token.
	Token accessToken `json:"token,omitzero"`
}

// EntryName returns the opq entry that holds the login of a server. The endpoint is part of
// the name, so a manifest that points the server elsewhere cannot reuse its token.
func EntryName(server, endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	suffix := "_" + hex.EncodeToString(sum[:8])
	return entryPrefix + server[:min(len(server), maxEntryName-len(entryPrefix)-len(suffix))] + suffix
}

// CheckURL rejects addresses that would expose a token in transit.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("oauth: invalid URL")
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("oauth: %s://%s must use https", u.Scheme, u.Host)
}

// Stored reports whether a login is stored under entry.
func Stored(ctx context.Context, entry string) (bool, error) {
	out, err := runOPQ(ctx, nil, "list")
	if err != nil {
		return false, err
	}
	return slices.Contains(strings.Fields(string(out)), entry), nil
}

// Delete removes the login stored under entry. It returns ErrLoginRequired if there is none.
func Delete(ctx context.Context, entry string) error {
	unlock, err := lockChangedLogin(ctx, entry)
	if err != nil {
		return err
	}
	defer unlock()
	if ok, err := Stored(ctx, entry); err != nil {
		return err
	} else if !ok {
		return ErrLoginRequired
	}
	_, err = runOPQ(ctx, nil, "delete", entry)
	return err
}

func store(ctx context.Context, entry string, cred credential) error {
	data, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	_, err = runOPQ(ctx, data, "set", entry)
	return err
}

// runOPQ reports what opq wrote to stderr on failure. opq keeps secret values out of it.
func runOPQ(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "opq", args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return nil, errors.New("oauth: opq is not in PATH; install it from https://github.com/coreaiutils/opq")
	}
	if err != nil {
		return nil, fmt.Errorf("oauth: opq %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// lockChangedLogin locks entry for a login or a logout, and makes every TokenCache drop its token.
// A refresh waits for the same lock, so it cannot cache a token of the previous login.
func lockChangedLogin(ctx context.Context, entry string) (unlock func(), err error) {
	unlock, err = lockEntry(ctx, entry)
	if err != nil {
		return nil, err
	}
	path, err := lockPath(entry)
	if err == nil {
		now := time.Now()
		err = os.Chtimes(path, now, now)
	}
	if err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// loginChanged returns the time of the last login or logout, or zero if it is unknown.
func loginChanged(entry string) time.Time {
	path, err := lockPath(entry)
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func lockPath(entry string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".mcp_gateway", entry+".lock"), nil
}

// lockEntry serializes changes to entry between processes. Servers that rotate refresh tokens
// revoke the login when the same token is used twice.
func lockEntry(ctx context.Context, entry string) (unlock func(), err error) {
	path, err := lockPath(entry)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			// Closing the file releases the lock.
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("oauth: wait for another refresh: %w", ctx.Err())
		case <-time.After(lockPoll):
		}
	}
}
