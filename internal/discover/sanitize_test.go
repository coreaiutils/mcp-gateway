package discover

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNormalizeServerSanitizesArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
		keys []string
	}{
		{
			name: "flag followed by value",
			args: []string{"-y", "demo-mcp", "--api-key", "literal-123"},
			want: []string{"-y", "demo-mcp", "--api-key", "${DEMO_API_KEY}"},
			keys: []string{"DEMO_API_KEY"},
		},
		{
			name: "flag with inline value",
			args: []string{"--accessToken=literal-123"},
			want: []string{"--accessToken=${DEMO_ACCESSTOKEN}"},
			keys: []string{"DEMO_ACCESSTOKEN"},
		},
		{
			name: "docker env assignment",
			args: []string{"run", "-e", "GITHUB_TOKEN=literal-123", "-e", "LOG_LEVEL=debug", "img"},
			want: []string{"run", "-e", "GITHUB_TOKEN=${DEMO_GITHUB_TOKEN}", "-e", "LOG_LEVEL=debug", "img"},
			keys: []string{"DEMO_GITHUB_TOKEN"},
		},
		{
			name: "mcp-remote header",
			args: []string{"mcp-remote", "https://example.com/mcp", "--header", "Authorization: Bearer literal-123"},
			want: []string{"mcp-remote", "https://example.com/mcp", "--header", "Authorization: Bearer ${DEMO_TOKEN}"},
			keys: []string{"DEMO_TOKEN"},
		},
		{
			name: "header without space after colon",
			args: []string{"--header", "X-Api-Key:literal-123"},
			want: []string{"--header", "X-Api-Key:${DEMO_X_API_KEY}"},
			keys: []string{"DEMO_X_API_KEY"},
		},
		{
			name: "header scheme and spacing",
			args: []string{"--header", "Authorization:  bearer   literal-123 "},
			want: []string{"--header", "Authorization:  bearer   ${DEMO_TOKEN} "},
			keys: []string{"DEMO_TOKEN"},
		},
		{
			name: "literal next to a reference",
			args: []string{"--token=literal-123-${REGION}", "--header", "Authorization: Bearer ${MY_TOKEN}", "ghp_1234567890abcdefghij1234567890abcd-${REGION}"},
			want: []string{"--token=${DEMO_TOKEN}", "--header", "Authorization: Bearer ${MY_TOKEN}", "${DEMO_ARG_4}-${REGION}"},
			keys: []string{"DEMO_ARG_4", "DEMO_TOKEN"},
		},
		{
			name: "secret flag or variable holding a URL",
			args: []string{"--token", "https://example.com/capability-123", "API_KEY=https://example.com/capability-456"},
			want: []string{"--token", "${DEMO_TOKEN}", "API_KEY=${DEMO_API_KEY}"},
			keys: []string{"DEMO_API_KEY", "DEMO_TOKEN"},
		},
		{
			name: "secret value starting with a hyphen",
			args: []string{"--password", "-literal-123", "--secret", "--verbose", "-token", "-literal-456", "-token", "-v", "--password", "-"},
			want: []string{"--password", "${DEMO_PASSWORD}", "--secret", "--verbose", "-token", "${DEMO_TOKEN}", "-token", "-v", "--password", "-"},
			keys: []string{"DEMO_PASSWORD", "DEMO_TOKEN"},
		},
		{
			name: "secrets inside a shell script",
			args: []string{"-c", "curl -H 'Authorization: Bearer literal-123' https://ana:literal-456@example.com/x"},
			want: []string{"-c", "curl -H 'Authorization: Bearer ${DEMO_ARG_2}' https://ana:${DEMO_PASSWORD}@example.com/x"},
			keys: []string{"DEMO_ARG_2", "DEMO_PASSWORD"},
		},
		{
			name: "punctuation next to a reference",
			args: []string{"--password=${PREFIX}!@#$%^&*", "--auth", "${USER}:${PASS}"},
			want: []string{"--password=${DEMO_PASSWORD}", "--auth", "${USER}:${PASS}"},
			keys: []string{"DEMO_PASSWORD"},
		},
		{
			name: "image tags are not headers",
			args: []string{"run", "monkey:latest"},
			want: []string{"run", "monkey:latest"},
		},
		{
			name: "connection string password",
			args: []string{"postgres://app:literal-123@db.internal:5432/app?sslmode=disable"},
			want: []string{"postgres://app:${DEMO_PASSWORD}@db.internal:5432/app?sslmode=disable"},
			keys: []string{"DEMO_PASSWORD"},
		},
		{
			name: "known token format in positional argument",
			args: []string{"serve", "ghp_1234567890abcdefghij1234567890abcd"},
			want: []string{"serve", "${DEMO_ARG_2}"},
			keys: []string{"DEMO_ARG_2"},
		},
		{
			name: "distinct values never share a variable",
			args: []string{"--token", "first-value", "--token", "second-value", "--token", "first-value"},
			want: []string{"--token", "${DEMO_TOKEN}", "--token", "${DEMO_TOKEN_2}", "--token", "${DEMO_TOKEN}"},
			keys: []string{"DEMO_TOKEN", "DEMO_TOKEN_2"},
		},
		{
			name: "existing references and non-secret flags are preserved",
			args: []string{"--api-key", "${MY_KEY}", "--token", "secret://opq/demo", "--token-file", "/run/t", "--max-tokens", "100", "--author", "ana", "--password", "--verbose"},
			want: []string{"--api-key", "${MY_KEY}", "--token", "secret://opq/demo", "--token-file", "/run/t", "--max-tokens", "100", "--author", "ana", "--password", "--verbose"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.args)
			srv, _, sanitized := normalizeServer("demo", "", "", "npx", tc.args, "", nil, nil, "")
			if !slices.Equal(srv.Args, tc.want) {
				t.Errorf("Args = %q, want %q", srv.Args, tc.want)
			}
			if !slices.Equal(sanitized, tc.keys) {
				t.Errorf("sanitized keys = %q, want %q", sanitized, tc.keys)
			}
			if !slices.Equal(tc.args, original) {
				t.Errorf("caller args were mutated: %q", tc.args)
			}
		})
	}
}

func TestNormalizeServerSanitizesURL(t *testing.T) {
	cases := map[string]struct{ url, want string }{
		"query secret":          {"https://example.com/mcp?team=a&api_key=literal-123#x", "https://example.com/mcp?team=a&api_key=${WEB_API_KEY}#x"},
		"userinfo password":     {"https://ana:literal-123@example.com/mcp", "https://ana:${WEB_PASSWORD}@example.com/mcp"},
		"known token in path":   {"https://example.com/ghp_1234567890abcdefghij1234567890abcd/mcp", "https://example.com/${WEB_URL}/mcp"},
		"every component":       {"https://ghp_1234567890abcdefghij1234567890abcd@example.com/ghp_1234567890abcdefghij1234567890abce/${REGION}?token=literal-123", "https://${WEB_USER}@example.com/${WEB_URL}/${REGION}?token=${WEB_TOKEN}"},
		"existing placeholder":  {"https://example.com/mcp?api_key=${MY_KEY}", "https://example.com/mcp?api_key=${MY_KEY}"},
		"nothing secret":        {"https://example.com/mcp?team=a", "https://example.com/mcp?team=a"},
		"mixed literal and ref": {"https://example.com/mcp?token=${T}&secret=literal-123", "https://example.com/mcp?token=${T}&secret=${WEB_SECRET}"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _, _ := normalizeServer("web", "", "http", "", nil, tc.url, nil, nil, "")
			if srv.URL != tc.want {
				t.Errorf("URL = %q, want %q", srv.URL, tc.want)
			}
		})
	}
}

func TestDiscoveredArgsAndURLSecretsNeverReachManifest(t *testing.T) {
	home := t.TempDir()
	config := `{"mcpServers":{
		"demo":{"command":"npx","args":["demo-mcp","--api-key","literal-args-secret"]},
		"web":{"type":"http","url":"https://example.com/mcp?api_key=literal-url-secret"}
	}}`
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := DiscoverConfigs(DiscoverOptions{HomeDir: home, Sources: []string{"claude"}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "manifest.yaml")
	if err := manifest.Save(path, BuildManifest(res, nil)); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dump, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"literal-args-secret", "literal-url-secret"} {
		if strings.Contains(string(saved), secret) || strings.Contains(string(dump), secret) {
			t.Errorf("literal secret %q survived discovery", secret)
		}
	}
}

func TestGeneratedVariablesNeverShadowExistingOnes(t *testing.T) {
	srv, _, _ := normalizeServer("demo", "", "", "npx",
		[]string{"--token", "arg-secret", "--api-key", "shared-secret", "--password", "pw-secret", "${DEMO_PASSWORD}"}, "",
		map[string]string{"DEMO_TOKEN": "${EXISTING}", "DEMO_API_KEY": "shared-secret", "OTHER": "${LITERAL}", "LITERAL": "env-secret"}, nil, "")
	wantArgs := []string{"--token", "${DEMO_TOKEN_2}", "--api-key", "${DEMO_API_KEY}", "--password", "${DEMO_PASSWORD_2}", "${DEMO_PASSWORD}"}
	if !slices.Equal(srv.Args, wantArgs) {
		t.Errorf("Args = %q, want %q", srv.Args, wantArgs)
	}
	wantEnv := map[string]string{"DEMO_TOKEN": "${EXISTING}", "DEMO_API_KEY": "${DEMO_API_KEY}", "OTHER": "${LITERAL}", "LITERAL": "${LITERAL_2}"}
	if !maps.Equal(srv.Env, wantEnv) {
		t.Errorf("Env = %q, want %q", srv.Env, wantEnv)
	}
}

func TestArgReferenceIsNotReusedByHeader(t *testing.T) {
	srv, _, _ := normalizeServer("demo", "", "", "npx", []string{"${DEMO_TOKEN}"}, "", nil, map[string]string{"Authorization": "Bearer other-secret"}, "")
	if got, want := srv.Headers["Authorization"], "Bearer ${DEMO_TOKEN_2}"; got != want {
		t.Errorf("Authorization = %q, want %q", got, want)
	}
}

// Exporting the replaced literals must reproduce the original configuration.
func TestSanitizeRoundTrip(t *testing.T) {
	args := []string{
		"--token=a b-${REGION}", "--header", "Authorization:\tBEARER  x/y+z== ", "-e", "API_TOKEN=p@ss=word",
		"postgres://ana:p%40ss@db/app?password=q%20q", "--password", "-dash", "--password", "other", "--api-key", "${REGION}",
		"prefix$ghp_1234567890abcdefghij1234567890abcd",
	}
	const rawURL = "https://ana:p%40ss@example.com/ghp_1234567890abcdefghij1234567890abcd/${REGION}?token=t%2Bt&team=a#frag"
	secrets := newSecretSanitizer("demo")
	secrets.reserveReferences("${REGION}")
	expander := policy.Expander{Resolve: func(ref string) (string, error) {
		if literal, ok := secrets.values[strings.Trim(ref, "${}")]; ok {
			return literal, nil
		}
		return ref, nil
	}}
	for i, clean := range append(secrets.args(args), secrets.text("url", rawURL)) {
		want := append(slices.Clone(args), rawURL)[i]
		if got, err := expander.Expand(clean); err != nil || got != want {
			t.Errorf("round trip through %q = %q, %v, want %q", clean, got, err, want)
		}
	}
}

func TestProbeResolvesURLAndHidesItInErrors(t *testing.T) {
	t.Setenv("PROBE_PASSWORD", "resolved-password")
	t.Setenv("PROBE_KEY", "resolved-url-secret")
	server := mcp.NewServer(&mcp.Implementation{Name: "web", Version: "1"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, password, _ := r.BasicAuth(); password != "resolved-password" || r.URL.Query().Get("key") != "resolved-url-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	defer ts.Close()

	_, host, _ := strings.Cut(ts.URL, "://")
	servers := map[string]manifest.UpstreamServer{
		"up":   {Transport: "http", Mode: "live", URL: "http://ana:${PROBE_PASSWORD}@" + host + "/mcp?key=${PROBE_KEY}"},
		"down": {Transport: "http", Mode: "live", URL: "http://ana:${PROBE_PASSWORD}@127.0.0.1:1/${PROBE_KEY}?key=${PROBE_KEY}"},
	}
	res := ProbeServers(t.Context(), servers, 5*time.Second)
	if got := res["up"].Error; got != "" {
		t.Errorf("probe with a resolved URL failed: %s", got)
	}
	if got := res["down"].Error; got == "" || strings.Contains(got, "resolved-") {
		t.Errorf("probe error = %q, want a failure without the URL secrets", got)
	}
}

func TestProbeResolvesArgs(t *testing.T) {
	t.Setenv("PROBE_KEY", "resolved")
	out := filepath.Join(t.TempDir(), "args")
	ProbeServers(t.Context(), map[string]manifest.UpstreamServer{"child": {
		Transport: "stdio",
		Mode:      "live",
		Command:   manifest.CommandList{"/bin/sh", "-c", `printf '%s|' "$@" > "$0"`, out},
		Args:      []string{"--api-key", "${PROBE_KEY}", "${LOCAL}", "$${KEPT}"},
		Env:       map[string]string{"LOCAL": "from-env-block"},
	}}, 5*time.Second)
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "--api-key|resolved|from-env-block|${KEPT}|"; string(got) != want {
		t.Errorf("probed child args = %q, want %q", got, want)
	}
}

func TestProbeChildEnvironmentMatchesRuntime(t *testing.T) {
	t.Setenv("PROBE_OTHER_TOKEN", "other-service-token")
	t.Setenv("PROBE_SHARED", "shared")
	out := filepath.Join(t.TempDir(), "env")
	ProbeServers(t.Context(), map[string]manifest.UpstreamServer{"child": {
		Transport:  "stdio",
		Mode:       "live",
		Command:    manifest.CommandList{"/bin/sh", "-c", `printf '%s|%s' "$PROBE_OTHER_TOKEN" "$PROBE_SHARED" > "$0"`, out},
		InheritEnv: []string{"PROBE_SHARED"},
	}}, 5*time.Second)
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "|shared" {
		t.Errorf("probed child saw %q, want only the inherited variable", got)
	}
}

func TestCodexEnvVarsBecomeInheritEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	config := `[mcp_servers.demo]
command = "demo"
env_vars = ["LOCAL_TOKEN", { name = "NAMED", source = "local" }, { name = "PLAIN" }, { name = "REMOTE", source = "remote" }, "not valid"]
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	res := &DiscoveryResult{Servers: map[string]*DiscoveredServer{}}
	if err := discoverCodexTOML(path, res); err != nil {
		t.Fatal(err)
	}
	if got, want := res.Servers["demo"].Server.InheritEnv, []string{"LOCAL_TOKEN", "NAMED", "PLAIN"}; !slices.Equal(got, want) {
		t.Errorf("InheritEnv = %q, want %q", got, want)
	}
}
