package policy

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
)

func TestEngineEvaluateTool(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		cfg            manifest.PolicyConfig
		server         string
		toolName       string
		isReadOnly     bool
		srvCfg         manifest.UpstreamServer
		globalReadOnly bool
		dryRun         bool
		wantErr        error
	}{
		{
			name:       "read-only tool allowed under default policy",
			server:     "github",
			toolName:   "list_issues",
			isReadOnly: true,
			srvCfg:     manifest.UpstreamServer{},
			wantErr:    nil,
		},
		{
			name:           "read-only tool allowed in global read-only mode",
			server:         "github",
			toolName:       "list_issues",
			isReadOnly:     true,
			srvCfg:         manifest.UpstreamServer{Policy: "dry_run_only"},
			globalReadOnly: true,
			dryRun:         false,
			wantErr:        nil,
		},
		{
			name:       "deny_tools blocks read-only tool",
			server:     "github",
			toolName:   "list_issues",
			isReadOnly: true,
			srvCfg:     manifest.UpstreamServer{DenyTools: []string{"list_issues"}},
			dryRun:     true,
			wantErr:    ErrToolDenied,
		},
		{
			name:       "deny_tools matches prefixed tool name",
			server:     "github",
			toolName:   "github__delete_repo",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{DenyTools: []string{"delete_repo"}},
			wantErr:    ErrToolDenied,
		},
		{
			name:       "server policy deny blocks read-only and mutating tools",
			server:     "slack",
			toolName:   "list_channels",
			isReadOnly: true,
			srvCfg:     manifest.UpstreamServer{Policy: "deny"},
			dryRun:     true,
			wantErr:    ErrToolDenied,
		},
		{
			name:       "mutating tool allowed by default",
			server:     "linear",
			toolName:   "update_task_status",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{Policy: "allow"},
			wantErr:    nil,
		},
		{
			name:       "dry_run_only blocks live mutation",
			server:     "slack",
			toolName:   "post_message",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{Policy: "dry_run_only"},
			dryRun:     false,
			wantErr:    ErrDryRunOnly,
		},
		{
			name:       "dry_run_only permits dry_run mutation",
			server:     "slack",
			toolName:   "post_message",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{Policy: "dry_run_only"},
			dryRun:     true,
			wantErr:    nil,
		},
		{
			name:           "global read-only flag blocks live mutation",
			server:         "linear",
			toolName:       "update_task_status",
			isReadOnly:     false,
			srvCfg:         manifest.UpstreamServer{Policy: "allow"},
			globalReadOnly: true,
			dryRun:         false,
			wantErr:        ErrReadOnlyMode,
		},
		{
			name:           "global read-only flag allows dry-run preview",
			server:         "linear",
			toolName:       "update_task_status",
			isReadOnly:     false,
			srvCfg:         manifest.UpstreamServer{Policy: "allow"},
			globalReadOnly: true,
			dryRun:         true,
			wantErr:        nil,
		},
		{
			name:       "manifest policy read_only blocks live mutation",
			cfg:        manifest.PolicyConfig{ReadOnly: true},
			server:     "linear",
			toolName:   "update_task_status",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{},
			dryRun:     false,
			wantErr:    ErrReadOnlyMode,
		},
		{
			name:       "default_action dry_run_only inherited when server policy empty",
			cfg:        manifest.PolicyConfig{DefaultAction: "dry_run_only"},
			server:     "linear",
			toolName:   "update_task_status",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{},
			dryRun:     false,
			wantErr:    ErrDryRunOnly,
		},
		{
			name:       "invalid server policy rejected",
			server:     "linear",
			toolName:   "update_task_status",
			isReadOnly: false,
			srvCfg:     manifest.UpstreamServer{Policy: "yolo"},
			wantErr:    ErrInvalidPolicy,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			eng := NewEngine(tc.cfg)
			err := eng.EvaluateTool(tc.server, tc.toolName, tc.isReadOnly, tc.srvCfg, tc.globalReadOnly, tc.dryRun)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected nil error, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error wrapping %v, got %v", tc.wantErr, err)
			}
			var ve *ViolationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ViolationError, got %T", err)
			}
			if ve.Tool != tc.toolName || ve.Server != tc.server {
				t.Fatalf("unexpected ViolationError metadata: %+v", ve)
			}
		})
	}
}

func TestSafeJoin(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	baseDir := filepath.Join(root, "vfs")
	outsideDir := filepath.Join(root, "outside")

	if err := os.MkdirAll(filepath.Join(baseDir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(baseDir, "skills", "runbook.md")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Safe internal symlink pointing inside baseDir.
	if err := os.Symlink(insideFile, filepath.Join(baseDir, "skills", "alias.md")); err != nil {
		t.Fatal(err)
	}
	// Adversarial symlinks pointing outside baseDir.
	if err := os.Symlink(outsideFile, filepath.Join(baseDir, "escape_file.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(baseDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "future.txt"), filepath.Join(baseDir, "dangling_escape.txt")); err != nil {
		t.Fatal(err)
	}

	t.Run("valid existing file", func(t *testing.T) {
		got, err := SafeJoin(baseDir, "skills/runbook.md")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		realBase, _ := filepath.EvalSymlinks(baseDir)
		want := filepath.Join(realBase, "skills", "runbook.md")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("valid non-existent nested file", func(t *testing.T) {
		got, err := SafeJoin(baseDir, "blobs/nested/new.bin")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		realBase, _ := filepath.EvalSymlinks(baseDir)
		want := filepath.Join(realBase, "blobs", "nested", "new.bin")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("symlink confined within baseDir allowed", func(t *testing.T) {
		got, err := SafeJoin(baseDir, "skills/alias.md")
		if err != nil {
			t.Fatalf("unexpected error for internal symlink: %v", err)
		}
		realBase, _ := filepath.EvalSymlinks(baseDir)
		want := filepath.Join(realBase, "skills", "runbook.md")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	rejectCases := []struct {
		name    string
		relPath string
	}{
		{"parent traversal", "../outside/secret.txt"},
		{"nested parent traversal", "skills/../../outside/secret.txt"},
		{"inline dot-dot segment", "skills/../skills/runbook.md"},
		{"absolute unix path", "/etc/passwd"},
		{"leading backslash", `\etc\passwd`},
		{"empty relPath", ""},
		{"dot relPath", "."},
		{"nul byte", "skills/run\x00book.md"},
		{"file symlink escape", "escape_file.txt"},
		{"dir symlink escape existing leaf", "escape_dir/secret.txt"},
		{"dir symlink escape nonexistent leaf", "escape_dir/new_payload.txt"},
		{"dangling symlink escape", "dangling_escape.txt"},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			got, err := SafeJoin(baseDir, tc.relPath)
			if !errors.Is(err, ErrPathTraversal) {
				t.Fatalf("SafeJoin(%q) = (%q, %v), want ErrPathTraversal", tc.relPath, got, err)
			}
		})
	}
}

func TestSecretResolver(t *testing.T) {
	ctx := context.Background()

	t.Run("env var from os.LookupEnv", func(t *testing.T) {
		t.Setenv("MCPGW_TEST_TOKEN", "live-env-value")
		r := NewSecretResolver()
		got, err := r.ResolveString(ctx, "Bearer ${MCPGW_TEST_TOKEN}")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "Bearer live-env-value" {
			t.Fatalf("got %q, want %q", got, "Bearer live-env-value")
		}
	})

	t.Run("single-pass env expansion prevents recursion", func(t *testing.T) {
		env := map[string]string{
			"FIRST":  "${SECOND}",
			"SECOND": "should-not-expand",
		}
		r := NewSecretResolver(WithEnvLookup(func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		}))
		got, err := r.ResolveString(ctx, "${FIRST}")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "${SECOND}" {
			t.Fatalf("expected non-recursive expansion %q, got %q", "${SECOND}", got)
		}
	})

	t.Run("missing env var returns ErrEnvVarNotSet", func(t *testing.T) {
		r := NewSecretResolver(WithEnvLookup(func(string) (string, bool) {
			return "", false
		}))
		_, err := r.ResolveString(ctx, "${MISSING_API_KEY}")
		if !errors.Is(err, ErrEnvVarNotSet) {
			t.Fatalf("expected ErrEnvVarNotSet, got %v", err)
		}
	})

	t.Run("secret://opq/ calls opq get <key>", func(t *testing.T) {
		var gotName string
		var gotArgs []string
		r := NewSecretResolver(WithCommandRunner(func(_ context.Context, name string, args ...string) ([]byte, error) {
			gotName = name
			gotArgs = append([]string(nil), args...)
			return []byte("super-secret-opq-value\n"), nil
		}))

		got, err := r.ResolveString(ctx, "secret://opq/github_pat")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "super-secret-opq-value" {
			t.Fatalf("got %q, want trimmed secret", got)
		}
		if gotName != "opq" || !reflect.DeepEqual(gotArgs, []string{"get", "github_pat"}) {
			t.Fatalf("unexpected command invocation: %s %v", gotName, gotArgs)
		}
	})

	t.Run("secret://opq/ failure points to opq exec", func(t *testing.T) {
		r := NewSecretResolver(WithCommandRunner(func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("exit status 1")
		}))
		_, err := r.ResolveString(ctx, "secret://opq/github_pat")
		if !errors.Is(err, ErrSecretResolveFailed) {
			t.Fatalf("err = %v, want ErrSecretResolveFailed", err)
		}
		if !strings.Contains(err.Error(), "opq exec -e VAR=github_pat -- mcpgw serve") {
			t.Fatalf("error does not explain the supported opq path: %v", err)
		}
	})

	t.Run("secret://opq/ rejects malformed keys and unknown providers", func(t *testing.T) {
		r := NewSecretResolver(WithCommandRunner(func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("runner should not be invoked for invalid secret ref")
			return nil, nil
		}))

		for _, raw := range []string{"secret://opq/", "secret://opq/--flag", "secret://opq/has space", "secret://vault/item"} {
			if _, err := r.ResolveString(ctx, raw); !errors.Is(err, ErrInvalidSecretRef) {
				t.Fatalf("ResolveString(%q) err = %v, want ErrInvalidSecretRef", raw, err)
			}
		}
	})

	t.Run("exec provider requires explicit opt-in", func(t *testing.T) {
		called := false
		runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
			called = true
			if name != "sh" || len(args) != 2 || args[0] != "-c" {
				t.Fatalf("unexpected exec invocation: %s %v", name, args)
			}
			return []byte("from-exec\r\n"), nil
		}

		disabled := NewSecretResolver(WithCommandRunner(runner))
		if _, err := disabled.ResolveString(ctx, "exec:echo hi"); !errors.Is(err, ErrExecDisabled) {
			t.Fatalf("expected ErrExecDisabled, got %v", err)
		}
		if called {
			t.Fatal("runner must not be called when exec is disabled")
		}

		enabled := NewSecretResolver(WithCommandRunner(runner), WithAllowExec(true))
		got, err := enabled.ResolveString(ctx, "exec:echo hi")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "from-exec" {
			t.Fatalf("got %q, want %q", got, "from-exec")
		}
	})

	t.Run("ResolveEnv merges without mutating baseEnv", func(t *testing.T) {
		envMap := map[string]string{
			"HOST_TOKEN": "tok-123",
		}
		r := NewSecretResolver(
			WithEnvLookup(func(k string) (string, bool) { v, ok := envMap[k]; return v, ok }),
			WithCommandRunner(func(_ context.Context, name string, args ...string) ([]byte, error) {
				return []byte("opq-456\n"), nil
			}),
		)

		base := []string{"PATH=/usr/bin", "EXISTING=old"}
		origBase := append([]string(nil), base...)

		resolved, err := r.ResolveEnv(ctx, base, map[string]string{
			"EXISTING":   "${HOST_TOKEN}",
			"OPQ_SECRET": "secret://opq/linear_key",
			"LITERAL":    "plain",
		})
		if err != nil {
			t.Fatalf("ResolveEnv failed: %v", err)
		}
		if !reflect.DeepEqual(base, origBase) {
			t.Fatalf("baseEnv was mutated: got %v, want %v", base, origBase)
		}
		want := []string{
			"PATH=/usr/bin",
			"EXISTING=tok-123",
			"LITERAL=plain",
			"OPQ_SECRET=opq-456",
		}
		if !reflect.DeepEqual(resolved, want) {
			t.Fatalf("ResolveEnv = %v, want %v", resolved, want)
		}
	})
}

func TestRedactor(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]string{`custom_tok_[a-z0-9]{8}`})
	if err != nil {
		t.Fatalf("NewRedactor failed: %v", err)
	}

	secrets := []struct {
		name   string
		input  string
		secret string
	}{
		{"bearer", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9.payload.sig"},
		{"github_pat_classic", "token ghp_1234567890abcdefghij1234567890abcd done", "ghp_1234567890abcdefghij1234567890abcd"},
		{"github_pat_fine", "github_pat_11ABCDEF0123456789_abcdef0123456789", "github_pat_11ABCDEF0123456789_abcdef0123456789"},
		{"aws_access_key", "key=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"aws_secret_key", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{"openai_key", "openai sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"},
		{"anthropic_key", "anthropic sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345", "sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345"},
		{"generic_password", `password="superSecret99!"`, "superSecret99!"},
		{"custom_pattern", "saw custom_tok_ab12cd34 in log", "custom_tok_ab12cd34"},
	}

	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			out := redactor.RedactString(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q leaked in %q", tc.secret, out)
			}
			if !strings.Contains(out, RedactedPlaceholder) {
				t.Fatalf("expected placeholder %q in %q", RedactedPlaceholder, out)
			}
		})
	}

	t.Run("invalid custom pattern returns error", func(t *testing.T) {
		if _, err := NewRedactor([]string{"[unclosed"}); err == nil {
			t.Fatal("expected error for invalid regex")
		}
	})

	t.Run("RedactMap deep copies and scrubs nested secrets", func(t *testing.T) {
		input := map[string]any{
			"service":       "github",
			"password":      "hunter2",
			"authorization": "Bearer abcdef123456",
			"nested": map[string]any{
				"api_key": "short",
				"message": "failed with ghp_1234567890abcdefghij1234567890abcd",
			},
			"items": []any{
				"ok",
				"sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345",
				map[string]any{"token": "xyz987"},
			},
		}

		scrubbed := redactor.RedactMap(input)

		// Input must remain untouched.
		if input["password"] != "hunter2" {
			t.Fatal("input map was mutated")
		}
		if scrubbed["service"] != "github" {
			t.Fatalf("non-sensitive field altered: %v", scrubbed["service"])
		}
		if scrubbed["password"] != RedactedPlaceholder {
			t.Fatalf("password not redacted: %v", scrubbed["password"])
		}
		if scrubbed["authorization"] != RedactedPlaceholder {
			t.Fatalf("authorization not redacted: %v", scrubbed["authorization"])
		}
		nested := scrubbed["nested"].(map[string]any)
		if nested["api_key"] != RedactedPlaceholder {
			t.Fatalf("nested api_key not redacted: %v", nested["api_key"])
		}
		if strings.Contains(nested["message"].(string), "ghp_") {
			t.Fatalf("nested message leaked token: %v", nested["message"])
		}
		items := scrubbed["items"].([]any)
		if strings.Contains(items[1].(string), "sk-ant-") {
			t.Fatalf("slice item leaked anthropic key: %v", items[1])
		}
		if items[2].(map[string]any)["token"] != RedactedPlaceholder {
			t.Fatalf("slice map token not redacted: %v", items[2])
		}
	})

	t.Run("concurrent redaction under race detector", func(t *testing.T) {
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					out := redactor.RedactString("Bearer tok1234567890 AKIAIOSFODNN7EXAMPLE custom_tok_1234abcd")
					if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(out, "custom_tok_1234abcd") {
						t.Errorf("concurrent redaction leaked secret: %q", out)
					}
				}
			}()
		}
		wg.Wait()
	})
}

type sampleRedactedError struct {
	msg string
}

func (e sampleRedactedError) Error() string    { return e.msg }
func (e sampleRedactedError) IsRedacted() bool { return true }

func TestRedactedErrorContract(t *testing.T) {
	t.Parallel()
	var err error = sampleRedactedError{msg: "failed: " + RedactedPlaceholder}
	var re RedactedError
	if !errors.As(err, &re) || !re.IsRedacted() {
		t.Fatalf("expected error to satisfy RedactedError interface")
	}
}

func naiveRedactOracle(s string, custom []*regexp.Regexp) string {
	out := s
	for _, spec := range builtinRedactSpecs {
		re := regexp.MustCompile(spec.pattern)
		out = re.ReplaceAllString(out, spec.replacement)
	}
	for _, re := range custom {
		out = re.ReplaceAllString(out, RedactedPlaceholder)
	}
	return out
}

func TestRedactorDifferentialEquivalence(t *testing.T) {
	t.Parallel()

	opt := DefaultRedactor()

	// Compile oracle once for speed across thousands of test vectors.
	oracleRules := make([]redactRule, len(builtinRedactSpecs))
	for i, spec := range builtinRedactSpecs {
		oracleRules[i] = redactRule{
			re:          regexp.MustCompile(spec.pattern),
			replacement: spec.replacement,
		}
	}
	runOracle := func(s string) string {
		out := s
		for _, rule := range oracleRules {
			out = rule.re.ReplaceAllString(out, rule.replacement)
		}
		return out
	}

	// 1. Exhaustive handcrafted vectors covering all 10 patterns, mixed case,
	// Unicode SimpleFold (U+212A Kelvin 'K' and U+017F long 'ſ'), PT-BR text,
	// boundary offsets (0..15 and end-of-string), and multi-rule interactions.
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----"
	pemMinimal := "-----BEGIN PRIVATE KEY----------END PRIVATE KEY-----"
	vectors := []string{
		"",
		"a",
		"short",
		"1234567",
		"12345678",
		`{"id":1015,"repo":"core-platform","service":"auth-service","priority":"P0","state":"open","comments_count":8,"body":"Ação de autenticação concluída com sucesso sem vazamento."}`,
		// Rule 0: PEM variants at offset 0 and shifted offsets
		pemKey,
		"x" + pemKey,
		"prefix " + pemKey + " suffix",
		pemMinimal,
		"-----BEGIN EC PRIVATE KEY-----\nline1\nline2\n-----END EC PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----abc-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN PUBLIC KEY-----not-a-private-key-----END PUBLIC KEY-----",
		// Rule 1: Bearer variants (minimum length 8, mixed case, all \s chars, boundaries)
		"Bearer a",
		"bearer a",
		"BEARER\ta",
		"bEaReR\nabc123+/=",
		"BeArEr\r\fXYZ-._~+/==",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"notBearer abc123",
		"Bearer ",
		"12345Bearer tok999",
		"123456Bearer tok999",
		"1234567Bearer tok999",
		// Rule 2: GitHub classic PATs (all 5 prefixes + boundary lengths 19/20)
		"ghp_12345678901234567890",
		"gho_12345678901234567890",
		"ghu_12345678901234567890",
		"ghs_12345678901234567890",
		"ghr_12345678901234567890",
		"ghp_1234567890123456789", // 19 chars (too short)
		"ghz_12345678901234567890",
		"x ghp_12345678901234567890 y",
		// Rule 3: GitHub fine-grained PATs
		"github_pat_12345678901234567890",
		"github_pat_1234567890123456789", // 19 chars (too short)
		"prefix github_pat_11ABCDEF0123456789_abcdef0123456789 suffix",
		// Rule 4: AWS Access Key IDs (all 4 prefixes + near misses)
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
		"ABIAIOSFODNN7EXAMPLE",
		"ACCAIOSFODNN7EXAMPLE",
		"AKIAIOSFODNN7EXAMPL",  // 15 chars
		"akiaiosfodnn7example", // lowercase (must not match)
		"token=AKIAIOSFODNN7EXAMPLE.",
		// Rule 5: AWS Secret Access Key (mixed case, :, =, whitespace, quotes, Unicode SimpleFold)
		"aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"AWS_SECRET_ACCESS_KEY : 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'",
		`Aws_Secret_Access_Key   =   "012345678901234567890123456789"`,
		"aws_secret_access_key=short12345",
		"aws_secret_access_\u212Aey=012345678901234567890123456789",
		"aw\u017F_\u017Fecret_acce\u017F\u017F_key=012345678901234567890123456789",
		// Rule 6 & 7: Anthropic & OpenAI keys
		"sk-ant-1234567890123456",
		"sk-ant-123456789012345", // 15 chars
		"sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345",
		"sk-12345678901234567890",
		"sk-proj-12345678901234567890",
		"sk-svcacct-12345678901234567890",
		"sk-live-12345678901234567890",
		"sk-test-12345678901234567890",
		"sk-1234567890123456789", // 19 chars
		// Rule 8: Slack tokens (all 5 classes)
		"xoxb-1234567890",
		"xoxa-1234567890",
		"xoxp-1234567890",
		"xoxr-1234567890",
		"xoxs-1234567890",
		"xoxb-123456789", // 9 chars
		"xoxz-1234567890",
		// Rule 9: All generic KV keywords, delimiters, quotes, whitespace, mixed case, Unicode SimpleFold
		"api_key=abcdef",
		"api-key: abcdef",
		"APIKEY=abcdef",
		"api__key=abcdef", // double underscore should NOT match
		"secret_key=abcdef",
		"SECRET-KEY : 'abcdef'",
		"secretkey=abcdef",
		"access_token=abcdef",
		"access-token: abcdef",
		"accesstoken=abcdef",
		"auth_token=abcdef",
		"auth-token: abcdef",
		"AUTHTOKEN=abcdef",
		"client_secret=abcdef",
		"client-secret : \"abcdef\"",
		"clientsecret=abcdef",
		"password=abcdef",
		"PASSWORD\t:\n\"abcdef\"",
		"passwd=abcdef",
		"PASSWD = abcdef",
		"private_key=abcdef",
		"private-key: abcdef",
		"privatekey=abcdef",
		"secret=abcdef",
		"secret=abcde", // 5 chars (too short)
		"secret   =   abcdef",
		"a     = abcdef",
		// Unicode SimpleFold U+212A ('K') & U+017F ('ſ')
		"api_\u212Aey=abcdef",
		"auth_to\u212Aen: abcdef",
		"private-\u212Aey=abcdef",
		"\u017Fecret=abcdef",
		"pa\u017F\u017Fword=abcdef",
		"pa\u017F\u017Fwd: abcdef",
		"acce\u017F\u017F_to\u212Aen = 'abcdef'",
		// Multi-rule interactions
		"password=AKIAIOSFODNN7EXAMPLE",
		"secret=xoxb-1234567890",
		"secret=\"Bearer mytoken12345\"",
		"api_key=" + pemKey,
		"Bearer " + pemKey,
		"ação: configuração com password=segredo_pt_br_123 e token ghp_1234567890abcdefghij1234",
		"日本語テスト secret: ひみつ123456 終わり",
	}

	// Test every vector both directly and padded across all alignment offsets 0..17
	// to exercise prologue (0..5), 8-byte loop, and epilogue boundaries.
	for _, base := range vectors {
		for pad := 0; pad <= 17; pad++ {
			s := strings.Repeat(" ", pad) + base
			if got, want := opt.RedactString(s), runOracle(s); got != want {
				t.Fatalf("mismatch (pad=%d) for %q:\n got: %q\nwant: %q", pad, s, got, want)
			}
			sTail := base + strings.Repeat(" ", pad)
			if got, want := opt.RedactString(sTail), runOracle(sTail); got != want {
				t.Fatalf("mismatch (tailPad=%d) for %q:\n got: %q\nwant: %q", pad, sTail, got, want)
			}
		}
	}

	// 2. Custom patterns (including short <8-byte custom patterns that must still run).
	customRedactor, err := NewRedactor([]string{`XYZ`, `tok_[0-9]{4}`})
	if err != nil {
		t.Fatalf("NewRedactor custom: %v", err)
	}
	customOracle := []*regexp.Regexp{regexp.MustCompile(`XYZ`), regexp.MustCompile(`tok_[0-9]{4}`)}
	for _, s := range []string{"XYZ", "aXYZb", "tok_1234", "Bearer abc tok_9876 XYZ", "clean"} {
		if got, want := customRedactor.RedactString(s), naiveRedactOracle(s, customOracle); got != want {
			t.Fatalf("custom mismatch for %q:\n got: %q\nwant: %q", s, got, want)
		}
	}

	// 3. Deterministic randomized differential fuzzing (2,500 generated strings).
	rng := rand.New(rand.NewSource(20261212))
	fragments := []string{
		`{"id":42,"repo":"core-platform","body":"ok"}`,
		"ação autenticação usuário configuração ",
		"Bearer ", "bearer\t", "BEARER\n", "BeArEr ",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"AKIA", "ASIA", "ABIA", "ACCA",
		"aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "aw\u017F_secret_access_\u212Aey",
		"sk-ant-", "sk-proj-", "sk-svcacct-", "sk-live-", "sk-test-", "sk-",
		"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
		"api_key", "api-key", "apikey", "API_\u212AEY",
		"secret_key", "access_token", "auth_token", "client_secret",
		"password", "PASSWD", "pa\u017F\u017Fword", "private_key", "secret", "\u017Fecret",
		"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----",
		":", "=", " : ", " = ", "\t=\n", `"`, `'`, " ", "\n", ";", "}", "]",
		"0123456789ABCDEF", "abcdef0123456789abcdef", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"short", "12345", "123456", "a", "_", "-", "b", "B", "k", "x", "A",
	}
	for iter := 0; iter < 2500; iter++ {
		parts := 1 + rng.Intn(10)
		var sb strings.Builder
		for p := 0; p < parts; p++ {
			sb.WriteString(fragments[rng.Intn(len(fragments))])
		}
		s := sb.String()
		got := opt.RedactString(s)
		want := runOracle(s)
		if got != want {
			t.Fatalf("fuzz iter %d mismatch for %q:\n got: %q\nwant: %q", iter, s, got, want)
		}
	}
}

func TestIsSensitiveKeyDifferentialAndRedactMapImmutability(t *testing.T) {
	t.Parallel()

	keys := []string{
		"", "id", "ok", "key", "pass", "tok", "sec",
		"password", "PASSWORD", "user_Password_hash", "  PassWd  ",
		"secret", "MY_SECRET", "token", "access_token", "X-Auth-Token",
		"api_key", "API_KEY", "apikey", "ApiKey",
		"authorization", "Authorization", "private_key", "PRIVATE_KEY",
		"access_key", "ACCESS_KEY", "credential", "Credentials",
		"cookie", "Set-Cookie", "service", "priority", "comments_count",
		"ação_token", "configuração", "API_\u212AEY", "t\u00F6ken", "PASSW\u00D6RD",
	}
	for _, k := range keys {
		want := isSensitiveKeyUnicode(k)
		got := isSensitiveKey(k)
		if got != want {
			t.Errorf("isSensitiveKey(%q) = %v, want %v", k, got, want)
		}
	}

	// Verify RedactMap never mutates caller's maps or slices (even on clean input).
	r := DefaultRedactor()
	strSlice := []string{"hello", "world"}
	mapSlice := []map[string]any{{"name": "alpha", "count": 1}}
	anySlice := []any{"plain", map[string]any{"k": "v"}}
	in := map[string]any{
		"strings": strSlice,
		"maps":    mapSlice,
		"any":     anySlice,
		"nilAny":  ([]any)(nil),
	}

	out := r.RedactMap(in)
	out["strings"].([]string)[0] = "mutated"
	out["maps"].([]map[string]any)[0]["name"] = "mutated"
	out["any"].([]any)[0] = "mutated"
	out["any"].([]any)[1].(map[string]any)["k"] = "mutated"

	if strSlice[0] != "hello" || mapSlice[0]["name"] != "alpha" || anySlice[0] != "plain" || anySlice[1].(map[string]any)["k"] != "v" {
		t.Fatalf("RedactMap aliased caller input slices/maps")
	}
}

func TestEngineEvaluateToolPrefixNormalization(t *testing.T) {
	t.Parallel()

	eng := NewEngine(manifest.PolicyConfig{DefaultAction: "  DRY_RUN_ONLY "})
	cases := []struct {
		name     string
		server   string
		toolName string
		srvCfg   manifest.UpstreamServer
		wantErr  error
	}{
		{
			name:     "dot prefix in toolName matches unprefixed deny",
			server:   "github",
			toolName: "github.delete_repo",
			srvCfg:   manifest.UpstreamServer{DenyTools: []string{"delete_repo"}},
			wantErr:  ErrToolDenied,
		},
		{
			name:     "double-underscore deny matches dot toolName mixed case",
			server:   "GitHub",
			toolName: "GITHUB.Delete_Repo",
			srvCfg:   manifest.UpstreamServer{DenyTools: []string{"  github__delete_repo  "}},
			wantErr:  ErrToolDenied,
		},
		{
			name:     "dot deny matches unprefixed toolName",
			server:   "github",
			toolName: "delete_repo",
			srvCfg:   manifest.UpstreamServer{DenyTools: []string{"github.delete_repo"}},
			wantErr:  ErrToolDenied,
		},
		{
			name:     "whitespace server policy falls back to pre-normalized default",
			server:   "linear",
			toolName: "update_issue",
			srvCfg:   manifest.UpstreamServer{Policy: "   "},
			wantErr:  ErrDryRunOnly,
		},
		{
			name:     "mixed-case allow server policy overrides default",
			server:   "linear",
			toolName: "update_issue",
			srvCfg:   manifest.UpstreamServer{Policy: " ALLOW "},
			wantErr:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := eng.EvaluateTool(tc.server, tc.toolName, false, tc.srvCfg, false, false)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected nil, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestSafeJoinCanonical(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	baseDir := filepath.Join(root, "vfs")
	outsideDir := filepath.Join(root, "outside")

	if err := os.MkdirAll(filepath.Join(baseDir, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(baseDir, "skills", "runbook.md")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	singleFile := filepath.Join(baseDir, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json")
	if err := os.WriteFile(singleFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Internal symlink, escaping file/dir symlinks, and dangling symlinks (absolute & relative).
	if err := os.Symlink(insideFile, filepath.Join(baseDir, "skills", "alias.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(baseDir, "escape_file.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(baseDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "future.txt"), filepath.Join(baseDir, "dangling_abs.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/future_rel.txt", filepath.Join(baseDir, "dangling_rel.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("escape_dir/nested.txt", filepath.Join(baseDir, "dangling_via_escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("skills/future_ok.md", filepath.Join(baseDir, "dangling_inside.md")); err != nil {
		t.Fatal(err)
	}

	canonBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	canonBase = filepath.Clean(canonBase)

	validCases := []struct {
		rel  string
		want string
	}{
		{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json", filepath.Join(canonBase, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json")},
		{"skills/runbook.md", filepath.Join(canonBase, "skills", "runbook.md")},
		{"skills/alias.md", filepath.Join(canonBase, "skills", "runbook.md")},
		{"blobs/nested/new.bin", filepath.Join(canonBase, "blobs", "nested", "new.bin")},
		{"dangling_inside.md", filepath.Join(canonBase, "skills", "future_ok.md")},
	}
	for _, tc := range validCases {
		got, err := SafeJoinCanonical(canonBase, tc.rel)
		if err != nil {
			t.Errorf("SafeJoinCanonical(%q) unexpected error: %v", tc.rel, err)
			continue
		}
		if got != tc.want {
			t.Errorf("SafeJoinCanonical(%q) = %q, want %q", tc.rel, got, tc.want)
		}
		// Must match SafeJoin identically.
		gotSlow, errSlow := SafeJoin(baseDir, tc.rel)
		if errSlow != nil || gotSlow != got {
			t.Errorf("SafeJoinCanonical vs SafeJoin mismatch for %q: (%q,%v) vs (%q,%v)", tc.rel, got, err, gotSlow, errSlow)
		}
	}

	rejectCases := []string{
		"",
		"   ",
		".",
		"./.",
		"..",
		"../outside/secret.txt",
		"skills/../../outside/secret.txt",
		"skills/../skills/runbook.md",
		"/etc/passwd",
		`\etc\passwd`,
		"skills/run\x00book.md",
		"escape_file.txt",
		"escape_dir/secret.txt",
		"escape_dir/new.txt",
		"dangling_abs.txt",
		"dangling_rel.txt",
		"dangling_via_escape.txt",
	}
	for _, rel := range rejectCases {
		if got, err := SafeJoinCanonical(canonBase, rel); !errors.Is(err, ErrPathTraversal) {
			t.Errorf("SafeJoinCanonical(%q) = (%q, %v), want ErrPathTraversal", rel, got, err)
		}
	}

	if _, err := SafeJoinCanonical("", "ok.txt"); !errors.Is(err, ErrPathTraversal) {
		t.Errorf("empty canonicalBase should fail with ErrPathTraversal, got %v", err)
	}
	if _, err := SafeJoinCanonical(canonBase+"\x00bad", "ok.txt"); !errors.Is(err, ErrPathTraversal) {
		t.Errorf("NUL in canonicalBase should fail with ErrPathTraversal, got %v", err)
	}
	// Verify sibling prefix trap (e.g. /tmp/vfs2 is NOT inside /tmp/vfs).
	siblingDir := canonBase + "2"
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(siblingDir, filepath.Join(canonBase, "sibling_escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoinCanonical(canonBase, "sibling_escape/file.txt"); !errors.Is(err, ErrPathTraversal) {
		t.Errorf("sibling prefix symlink escape should fail with ErrPathTraversal, got %v", err)
	}

	// Verify SafeJoinCanonicalStat returns FileInfo on existing regular file,
	// nil on nonexistent leaf or internal symlink, and rejects escaping symlinks.
	gotPath, info, err := SafeJoinCanonicalStat(canonBase, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json")
	if err != nil || info == nil || !info.Mode().IsRegular() || info.Size() != 2 || gotPath != filepath.Join(canonBase, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.json") {
		t.Fatalf("SafeJoinCanonicalStat existing regular file: path=%q info=%v err=%v", gotPath, info, err)
	}
	if gotPath, info, err = SafeJoinCanonicalStat(canonBase, "blobs/missing.bin"); err != nil || info != nil || gotPath != filepath.Join(canonBase, "blobs", "missing.bin") {
		t.Fatalf("SafeJoinCanonicalStat missing file: path=%q info=%v err=%v", gotPath, info, err)
	}
	if gotPath, info, err = SafeJoinCanonicalStat(canonBase, "skills/alias.md"); err != nil || info != nil || gotPath != filepath.Join(canonBase, "skills", "runbook.md") {
		t.Fatalf("SafeJoinCanonicalStat internal symlink: path=%q info=%v err=%v", gotPath, info, err)
	}
	if _, _, err = SafeJoinCanonicalStat(canonBase, "escape_file.txt"); !errors.Is(err, ErrPathTraversal) {
		t.Fatalf("SafeJoinCanonicalStat escaping symlink: expected ErrPathTraversal, got %v", err)
	}
}
