package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	opqPrefix             = "secret://opq/"
	secretSchemePrefix    = "secret://"
	execPrefix            = "exec:"
	defaultCommandTimeout = 10 * time.Second
)

var (
	// ErrEnvVarNotSet is returned when a referenced ${ENV_VAR} is absent from the environment.
	ErrEnvVarNotSet = errors.New("policy: environment variable not set")
	// ErrExecDisabled is returned when an exec:<cmd> secret reference is encountered without opt-in.
	ErrExecDisabled = errors.New("policy: exec secret provider is disabled")
	// ErrInvalidSecretRef is returned for malformed or unsupported secret:// references.
	ErrInvalidSecretRef = errors.New("policy: invalid secret reference")
	// ErrSecretResolveFailed is returned when an external secret provider command fails.
	ErrSecretResolveFailed = errors.New("policy: secret provider command failed")

	envPlaceholderRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
)

// CommandRunner executes an external command and returns its stdout bytes.
// Implementations must never log or persist returned secret values.
type CommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// EnvLookup looks up an environment variable by name (compatible with os.LookupEnv).
type EnvLookup func(key string) (string, bool)

// SecretOption configures a SecretResolver.
type SecretOption func(*SecretResolver)

// WithCommandRunner overrides the subprocess runner (primarily for unit tests).
func WithCommandRunner(runner CommandRunner) SecretOption {
	return func(r *SecretResolver) {
		if runner != nil {
			r.runner = runner
		}
	}
}

// WithEnvLookup overrides environment variable resolution (default: os.LookupEnv).
func WithEnvLookup(lookup EnvLookup) SecretOption {
	return func(r *SecretResolver) {
		if lookup != nil {
			r.envLookup = lookup
		}
	}
}

// WithAllowExec explicitly enables or disables the opt-in exec:<cmd> secret provider.
func WithAllowExec(allow bool) SecretOption {
	return func(r *SecretResolver) {
		r.allowExec = allow
	}
}

// WithOPQBinary sets the binary name or path used for secret://opq/<key> references.
func WithOPQBinary(bin string) SecretOption {
	return func(r *SecretResolver) {
		if strings.TrimSpace(bin) != "" {
			r.opqBin = bin
		}
	}
}

// WithCommandTimeout sets the fallback timeout applied to external secret commands
// when the caller's context has no deadline.
func WithCommandTimeout(d time.Duration) SecretOption {
	return func(r *SecretResolver) {
		if d > 0 {
			r.timeout = d
		}
	}
}

// SecretResolver lazily resolves ${ENV_VAR}, secret://opq/<key>, and optional exec:<cmd>
// placeholders strictly in memory without logging or persisting secret material.
type SecretResolver struct {
	runner    CommandRunner
	envLookup EnvLookup
	allowExec bool
	opqBin    string
	timeout   time.Duration
}

// NewSecretResolver constructs a SecretResolver with safe defaults:
// os.LookupEnv for ${ENV_VAR}, exec.CommandContext for secret://opq/<key>,
// and exec:<cmd> disabled unless explicitly opted in via WithAllowExec(true).
func NewSecretResolver(opts ...SecretOption) *SecretResolver {
	r := &SecretResolver{
		runner:    defaultCommandRunner,
		envLookup: os.LookupEnv,
		allowExec: false,
		opqBin:    "opq",
		timeout:   defaultCommandTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

func defaultCommandRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Intentionally omit stdout/stderr contents to avoid leaking secret values.
		return nil, fmt.Errorf("%w (%s): %v", ErrSecretResolveFailed, name, err)
	}
	return stdout.Bytes(), nil
}

// ResolveString resolves a raw string containing a secret://opq/<key> reference,
// an opt-in exec:<cmd> reference, or one or more ${ENV_VAR} placeholders.
// Resolved values are never logged or written to disk.
func (r *SecretResolver) ResolveString(ctx context.Context, raw string) (string, error) {
	if r == nil {
		r = NewSecretResolver()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if strings.HasPrefix(raw, secretSchemePrefix) {
		if !strings.HasPrefix(raw, opqPrefix) {
			return "", fmt.Errorf("%w: unsupported provider scheme", ErrInvalidSecretRef)
		}
		key := strings.TrimPrefix(raw, opqPrefix)
		if err := validateOPQKey(key); err != nil {
			return "", err
		}
		runCtx, cancel := r.withTimeout(ctx)
		defer cancel()

		out, err := r.runner(runCtx, r.opqBin, "get", key)
		if err != nil {
			return "", fmt.Errorf("%w: opq key %q: %v (if this opq version refuses non-interactive reads, run \"opq exec -e VAR=%s -- mcpgw serve --transport uds\" and reference ${VAR} instead)", ErrSecretResolveFailed, key, err, key)
		}
		return trimSecretOutput(out), nil
	}

	if strings.HasPrefix(raw, execPrefix) {
		if !r.allowExec {
			return "", ErrExecDisabled
		}
		cmdStr := strings.TrimSpace(strings.TrimPrefix(raw, execPrefix))
		if cmdStr == "" {
			return "", fmt.Errorf("%w: empty exec command", ErrInvalidSecretRef)
		}
		runCtx, cancel := r.withTimeout(ctx)
		defer cancel()

		out, err := r.runner(runCtx, "sh", "-c", cmdStr)
		if err != nil {
			return "", fmt.Errorf("%w: exec provider failed: %v", ErrSecretResolveFailed, err)
		}
		return trimSecretOutput(out), nil
	}

	if !strings.Contains(raw, "${") {
		return raw, nil
	}

	// Single-pass replacement so resolved secret values containing "${...}" are
	// never recursively re-expanded.
	matches := envPlaceholderRe.FindAllStringSubmatchIndex(raw, -1)
	if len(matches) == 0 {
		return raw, nil
	}

	var b strings.Builder
	b.Grow(len(raw))
	last := 0
	for _, loc := range matches {
		b.WriteString(raw[last:loc[0]])
		varName := raw[loc[2]:loc[3]]
		val, ok := r.envLookup(varName)
		if !ok {
			return "", fmt.Errorf("%w: %s", ErrEnvVarNotSet, varName)
		}
		b.WriteString(val)
		last = loc[1]
	}
	b.WriteString(raw[last:])
	return b.String(), nil
}

// ResolveEnv merges resolved override values on top of baseEnv, returning a new
// KEY=VALUE environment slice suitable for exec.Cmd.Env without mutating baseEnv.
func (r *SecretResolver) ResolveEnv(ctx context.Context, baseEnv []string, overrides map[string]string) ([]string, error) {
	result := make([]string, len(baseEnv))
	copy(result, baseEnv)

	if len(overrides) == 0 {
		return result, nil
	}

	indexByKey := make(map[string]int, len(result))
	for i, entry := range result {
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			indexByKey[entry[:eq]] = i
		}
	}

	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return nil, fmt.Errorf("%w: invalid env key %q", ErrInvalidSecretRef, k)
		}
		resolved, err := r.ResolveString(ctx, overrides[k])
		if err != nil {
			return nil, fmt.Errorf("resolve env %q: %w", k, err)
		}
		entry := k + "=" + resolved
		if idx, exists := indexByKey[k]; exists {
			result[idx] = entry
		} else {
			indexByKey[k] = len(result)
			result = append(result, entry)
		}
	}
	return result, nil
}

func (r *SecretResolver) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline || r.timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, r.timeout)
}

func validateOPQKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: empty opq key", ErrInvalidSecretRef)
	}
	if strings.HasPrefix(key, "-") {
		return fmt.Errorf("%w: opq key %q must not start with '-'", ErrInvalidSecretRef, key)
	}
	if strings.ContainsAny(key, " \t\r\n\x00") {
		return fmt.Errorf("%w: opq key contains whitespace or control characters", ErrInvalidSecretRef)
	}
	return nil
}

func trimSecretOutput(out []byte) string {
	return strings.TrimRight(string(out), "\r\n")
}
