package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeOPQ keeps entries as files. Like opq, "exec" hides its own settings from the child.
const fakeOPQ = `#!/bin/sh
case "$1" in
list) ls "$OPQ_STORE" ;;
set) cat > "$OPQ_STORE/$2" ;;
delete) rm "$OPQ_STORE/$2" ;;
exec)
  var=${3%%=*}; name=${3#*=}
  [ -f "$OPQ_STORE/$name" ] || { echo "opq: resolve $name: secret not found" >&2; exit 1; }
  value=$(cat "$OPQ_STORE/$name"); shift 4
  exec env -u OPQ_STORE "$var=$value" "$@" ;;
*) exit 2 ;;
esac
`

// oauthServer is an MCP server with its own authorization server. It rotates refresh tokens,
// and revokes the login when one is used twice.
type oauthServer struct {
	*httptest.Server
	mcpServer *mcp.Server
	// existingApp accepts only an app created by hand, whose tokens never expire.
	existingApp bool

	mu        sync.Mutex
	challenge map[string]string // By authorization code.
	access    string
	refresh   string
	spent     map[string]bool
	refreshes int
	reused    bool
	issued    []string
}

func (s *oauthServer) with(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn()
}

// dropSessions makes clients connect again, as they do after an idle timeout.
func (s *oauthServer) dropSessions() {
	for session := range s.mcpServer.Sessions() {
		_ = session.Close()
	}
}

func newOAuthServer(t *testing.T) *oauthServer {
	t.Helper()
	s := &oauthServer{challenge: map[string]string{}, spent: map[string]bool{}}
	mcpServer := mcp.NewServer(&mcp.Implementation{Name: "remote", Version: "1"}, nil)
	mcp.AddTool(mcpServer, &mcp.Tool{Name: "get_greeting", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest, greetingArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "hello from remote"}}}, nil, nil
		})
	s.mcpServer = mcpServer
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return mcpServer }, nil)
	reply := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.MarshalWrite(w, v)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		s.with(func() { ok = s.access != "" && r.Header.Get("Authorization") == "Bearer "+s.access })
		if !ok {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=%q", s.URL+"/prm"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /prm", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]any{"resource": s.URL + "/mcp", "authorization_servers": []string{s.URL}})
	})
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		meta := map[string]any{
			"issuer": s.URL, "authorization_endpoint": s.URL + "/authorize", "token_endpoint": s.URL + "/token",
			"registration_endpoint": s.URL + "/register", "code_challenge_methods_supported": []string{"S256"},
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		}
		if s.existingApp {
			delete(meta, "registration_endpoint")
		}
		reply(w, 200, meta)
	})
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.UnmarshalRead(r.Body, &req)
		req["client_id"], req["client_secret"] = "client-1", "client-secret-1"
		req["token_endpoint_auth_method"] = "client_secret_post"
		reply(w, 201, req)
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q, code := r.URL.Query(), rand.Text()
		s.with(func() { s.challenge[code] = q.Get("code_challenge") })
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		grantError := func(code string) { reply(w, 400, map[string]string{"error": code}) }
		if r.FormValue("client_id") != "client-1" || r.FormValue("client_secret") != "client-secret-1" {
			grantError("invalid_client")
			return
		}
		if r.FormValue("resource") != s.URL+"/mcp" {
			grantError("invalid_target")
			return
		}
		switch r.FormValue("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if want := s.challenge[r.FormValue("code")]; want == "" || want != base64.RawURLEncoding.EncodeToString(sum[:]) {
				grantError("invalid_grant")
				return
			}
		case "refresh_token":
			got := r.FormValue("refresh_token")
			if s.spent[got] {
				s.reused, s.refresh = true, ""
			}
			if got == "" || got != s.refresh {
				grantError("invalid_grant")
				return
			}
			s.spent[got] = true
			s.refreshes++
		}
		s.access, s.refresh = "access-"+rand.Text(), "refresh-"+rand.Text()
		s.issued = append(s.issued, s.access, s.refresh)
		if s.existingApp {
			reply(w, 200, map[string]any{"access_token": s.access, "token_type": "user"})
			return
		}
		reply(w, 200, map[string]any{"access_token": s.access, "refresh_token": s.refresh, "token_type": "Bearer", "expires_in": 3600})
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

type greetingArgs struct {
	N float64 `json:"n"`
}

type authEnv struct {
	t        *testing.T
	bin      string
	store    string
	manifest string
	auth     string // The auth block of the server in the manifest.
	env      []string
}

func newAuthEnv(t *testing.T, endpoint string) *authEnv {
	t.Helper()
	dir := t.TempDir()
	e := &authEnv{t: t, bin: buildTestBinary(t), store: filepath.Join(dir, "store"), manifest: filepath.Join(dir, "manifest.yaml"), auth: "{type: oauth2, grant: authorization_code}"}
	tools := filepath.Join(dir, "bin")
	for _, d := range []string{e.store, tools} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The test plays the browser, so the real one must not open.
	for name, script := range map[string]string{"opq": fakeOPQ, "open": "#!/bin/sh\n", "xdg-open": "#!/bin/sh\n"} {
		if err := os.WriteFile(filepath.Join(tools, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	e.env = append(os.Environ(), "HOME="+dir, "OPQ_STORE="+e.store, "PATH="+tools+":"+os.Getenv("PATH"))
	e.setEndpoint(endpoint)
	return e
}

func (e *authEnv) setEndpoint(endpoint string) {
	e.t.Helper()
	dir := filepath.Dir(e.manifest)
	yaml := fmt.Sprintf(`version: "1.0"
gateway: {blobs_dir: %q, telemetry_path: %q}
upstream_servers:
  remote:
    transport: http
    url: %s
    auth: %s
`, filepath.Join(dir, "blobs"), filepath.Join(dir, "telemetry.jsonl"), endpoint, e.auth)
	if err := os.WriteFile(e.manifest, []byte(yaml), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *authEnv) command(args ...string) *exec.Cmd {
	cmd := exec.Command(e.bin, append(args, "--manifest", e.manifest)...)
	cmd.Env = e.env
	return cmd
}

func (e *authEnv) run(args ...string) string {
	e.t.Helper()
	out, err := e.command(args...).CombinedOutput()
	if err != nil {
		e.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

// login runs "auth login" and visits the printed address. It returns everything printed.
func (e *authEnv) login() string {
	e.t.Helper()
	cmd := e.command("auth", "login", "remote")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		e.t.Fatal(err)
	}
	var stdout strings.Builder
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	var printed strings.Builder
	for sc := bufio.NewScanner(stderr); sc.Scan(); {
		printed.WriteString(sc.Text() + "\n")
		if !strings.HasPrefix(sc.Text(), "http") {
			continue
		}
		resp, err := http.Get(sc.Text())
		if err != nil {
			e.t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if err := cmd.Wait(); err != nil {
		e.t.Fatalf("login: %v\n%s", err, printed.String())
	}
	return printed.String() + stdout.String()
}

func (e *authEnv) gateway() *mcp.ClientSession {
	e.t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(e.t.Context(), &mcp.CommandTransport{Command: e.command("serve")}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = session.Close() })
	return session
}

func greet(t *testing.T, session *mcp.ClientSession) string {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "execute",
		// The timestamp keeps the response cache out of the way.
		Arguments: map[string]any{"code": `return mcp.remote.get_greeting({n: Date.now() + Math.random()})`},
	})
	if err != nil {
		return err.Error()
	}
	out, _ := json.Marshal(res)
	return string(out)
}

func TestSubprocessOAuthLogin(t *testing.T) {
	t.Parallel()
	remote := newOAuthServer(t)
	e := newAuthEnv(t, remote.URL+"/mcp")
	wantGreeting := func(step, got string) {
		t.Helper()
		if !strings.Contains(got, "hello from remote") {
			t.Fatalf("%s: %s", step, got)
		}
	}
	wantLoginError := func(step, got string) {
		t.Helper()
		if !strings.Contains(got, "mcpgw auth login remote") {
			t.Fatalf("%s: want the login command, got %s", step, got)
		}
	}

	if got := e.run("auth", "status"); !strings.Contains(got, "no login") {
		t.Fatalf("status before login = %q", got)
	}
	session := e.gateway()
	wantLoginError("before login", greet(t, session))

	printed := e.login()
	if !strings.Contains(printed, "logged in to remote, 1 tools available") {
		t.Fatalf("login printed %q", printed)
	}
	if got := e.run("auth", "status"); !strings.Contains(got, "login stored in opq as mcpgw_oauth_remote_") {
		t.Fatalf("status after login = %q", got)
	}
	wantGreeting("same gateway after login", greet(t, session))

	remote.with(func() { remote.access = "" })
	wantGreeting("after the server dropped the access token", greet(t, session))
	remote.dropSessions()
	wantGreeting("new session", greet(t, session)) // The refresh count below must not change.

	entries, err := os.ReadDir(e.store)
	if err != nil || len(entries) != 1 {
		t.Fatalf("store has %v, %v", entries, err)
	}
	stored, err := os.ReadFile(filepath.Join(e.store, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	remote.with(func() {
		if remote.refreshes != 2 || !strings.Contains(string(stored), remote.refresh) {
			t.Errorf("after %d refreshes, the store does not hold the latest token", remote.refreshes)
		}
		if strings.Contains(string(stored), "access-") {
			t.Error("the store holds an access token")
		}
		for _, secret := range remote.issued {
			if strings.Contains(printed, secret) {
				t.Error("login printed a token")
			}
		}
	})

	// A manifest that points the same name elsewhere must not send the token there.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token reached another address")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer other.Close()
	e.setEndpoint(other.URL + "/mcp")
	wantLoginError("other address", greet(t, e.gateway()))
	e.setEndpoint(remote.URL + "/mcp")

	remote.with(func() { remote.access, remote.refresh = "", "" })
	wantLoginError("after the server revoked the login", greet(t, session))
	e.login()
	wantGreeting("same gateway after a new login", greet(t, session))

	e.run("auth", "logout", "remote")
	if got := e.run("auth", "status"); !strings.Contains(got, "no login") {
		t.Fatalf("status after logout = %q", got)
	}
	remote.dropSessions()
	wantLoginError("new session after logout", greet(t, session))
	if remote.reused {
		t.Fatal("a refresh token was used twice")
	}
}

func TestSubprocessOAuthRefreshesOneAtATime(t *testing.T) {
	t.Parallel()
	remote := newOAuthServer(t)
	e := newAuthEnv(t, remote.URL+"/mcp")
	e.login()

	var wg sync.WaitGroup
	for range 6 {
		session := e.gateway()
		wg.Go(func() { greet(t, session) })
	}
	wg.Wait()
	remote.with(func() {
		if remote.reused || remote.refreshes < 6 {
			t.Fatalf("reused = %v after %d refreshes", remote.reused, remote.refreshes)
		}
	})
}

// Slack and similar servers have no client registration, and can issue tokens that never expire.
func TestSubprocessOAuthExistingApp(t *testing.T) {
	t.Parallel()
	remote := newOAuthServer(t)
	remote.existingApp = true
	e := newAuthEnv(t, remote.URL+"/mcp")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redirect := fmt.Sprintf("http://localhost:%d/slack/callback", ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	e.auth = fmt.Sprintf("{type: oauth2, grant: authorization_code, client_id: client-1, client_secret: '${APP_SECRET}', redirect_url: %q}", redirect)
	e.setEndpoint(remote.URL + "/mcp")

	if got := e.run("doctor"); !strings.Contains(got, "No login stored for remote: run `mcpgw auth login remote`") || strings.Contains(got, "APP_SECRET") {
		t.Fatalf("doctor before login: %s", got)
	}
	// Only the login needs the client secret, so the gateway below does not receive it.
	gatewayEnv := e.env
	e.env = append(slices.Clone(e.env), "APP_SECRET=client-secret-1")
	printed := e.login()
	e.env = gatewayEnv
	if !strings.Contains(printed, url.QueryEscape(redirect)) {
		t.Fatalf("the login did not use %s: %s", redirect, printed)
	}
	if got := e.run("doctor"); strings.Contains(got, "No login stored") {
		t.Fatalf("doctor after login: %s", got)
	}

	session := e.gateway()
	if got := greet(t, session); !strings.Contains(got, "hello from remote") {
		t.Fatal(got)
	}
	remote.with(func() { remote.access = "" })
	if got := greet(t, session); !strings.Contains(got, "rejected the stored login; run `mcpgw auth login remote`") {
		t.Fatalf("after the server revoked the token: %s", got)
	}
}

func TestSubprocessOAuthHint(t *testing.T) {
	t.Parallel()
	remote := newOAuthServer(t)
	e := newAuthEnv(t, remote.URL+"/mcp")
	const hint = "add `auth: {type: oauth2, grant: authorization_code}` to remote in the manifest"

	e.auth = "{type: none}"
	e.setEndpoint(remote.URL + "/mcp")
	if out, err := e.command("doctor", "--live").CombinedOutput(); err == nil || !strings.Contains(string(out), hint) {
		t.Errorf("doctor --live: %v\n%s", err, out)
	}

	home := filepath.Dir(e.manifest)
	config := fmt.Sprintf(`{"mcpServers": {"remote": {"type": "http", "url": %q}}}`, remote.URL+"/mcp")
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(e.bin, "init", "--out", filepath.Join(home, "new.yaml"))
	cmd.Env, cmd.Dir = e.env, home
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), hint) {
		t.Errorf("init: %v\n%s", err, out)
	}
}

func TestSubprocessOAuthHelpersRefuseDirectUse(t *testing.T) {
	t.Parallel()
	bin := buildTestBinary(t)
	for _, args := range [][]string{{"auth", "refresh", "entry"}, {"auth", "exchange", "/nonexistent"}} {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "internal to mcpgw") {
			t.Errorf("%v: %v, %s", args, err, out)
		}
	}
}
