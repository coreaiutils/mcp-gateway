package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/coreaiutils/mcp-gateway/internal/daemon"
	"github.com/coreaiutils/mcp-gateway/internal/manifest"
	"github.com/coreaiutils/mcp-gateway/internal/oauth"
	"github.com/coreaiutils/mcp-gateway/internal/policy"
	"github.com/coreaiutils/mcp-gateway/internal/sandbox"
	"github.com/coreaiutils/mcp-gateway/internal/server"
	"github.com/coreaiutils/mcp-gateway/internal/upstream"
)

var envPlaceholderRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// DoctorCmd checks manifest validity, secret env placeholders, 5-step Code-Mode MCP self-test, and live upstreams.
type DoctorCmd struct {
	Manifest string        `short:"m" help:"Path to gateway_manifest.yaml (optional when running --self-test)."`
	SelfTest bool          `name:"self-test" help:"Run the full 5-step Code-Mode MCP JSON-RPC 2.0 end-to-end self-test."`
	Live     bool          `help:"Ping live upstreams and discover their tools."`
	Timeout  time.Duration `default:"10s" help:"Per-server timeout for ping and tool discovery."`
	JSON     bool          `help:"Emit machine-readable JSON output."`
}

type doctorLiveCheck struct {
	Server     string  `json:"server"`
	Transport  string  `json:"transport"`
	Mode       string  `json:"mode"`
	OK         bool    `json:"ok"`
	DurationMS float64 `json:"duration_ms"`
	Tools      *int    `json:"tools,omitempty"`
	Error      string  `json:"error,omitempty"`
}

type doctorReport struct {
	Healthy        bool                   `json:"healthy"`
	ManifestPath   string                 `json:"manifest_path,omitempty"`
	ManifestValid  bool                   `json:"manifest_valid"`
	ManifestError  string                 `json:"manifest_error,omitempty"`
	Servers        int                    `json:"servers"`
	IndexedTools   *int                   `json:"indexed_tools"`
	ClassicTokens  int                    `json:"classic_schema_tokens,omitempty"`
	GatewayTokens  int                    `json:"gateway_schema_tokens,omitempty"`
	MissingEnvVars []string               `json:"missing_env_vars,omitempty"`
	WithheldEnv    []string               `json:"withheld_env_vars,omitempty"`
	MissingLogins  []string               `json:"missing_logins,omitempty"`
	LoginError     string                 `json:"login_error,omitempty"`
	SelfTest       *server.SelfTestReport `json:"self_test,omitempty"`
	LiveChecks     []doctorLiveCheck      `json:"live_checks,omitempty"`
}

func (c *DoctorCmd) Run(app *AppContext) error {
	report := doctorReport{
		Healthy:       true,
		ManifestValid: true,
	}

	var loadedManifest *manifest.Manifest
	manifestExplicit := strings.TrimSpace(c.Manifest)
	if manifestExplicit != "" || !c.SelfTest {
		m, path, err := loadManifestForCommand(manifestExplicit, app.Logger)
		if err != nil {
			report.Healthy = false
			report.ManifestValid = false
			report.ManifestError = err.Error()
		} else {
			loadedManifest = m
			report.ManifestPath = path
			report.Servers = len(m.UpstreamServers)
			report.MissingEnvVars = findMissingEnvVars(m)
			report.WithheldEnv = findWithheldEnvVars(m, os.Environ())
			if report.MissingLogins, err = findMissingLogins(app.Ctx, m); err != nil {
				report.LoginError = err.Error()
			}

			gw, gwErr := sandbox.NewGateway(app.Ctx, m, sandbox.WithLogger(app.Logger))
			if gwErr != nil {
				report.Healthy = false
				report.ManifestValid = false
				report.ManifestError = gwErr.Error()
			} else {
				c.checkTools(app.Ctx, gw, m, &report)
				_ = gw.Close()
			}
		}
	}

	if c.SelfTest {
		stReport, stErr := server.RunSelfTest(app.Ctx, nil)
		report.SelfTest = stReport
		if stErr != nil || stReport == nil || !stReport.Passed {
			report.Healthy = false
			if stErr != nil && report.ManifestError == "" {
				report.ManifestError = stErr.Error()
			}
		}
	}

	if c.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printDoctorReport(report, loadedManifest)
	}

	if !report.Healthy {
		return errors.New("doctor checks failed")
	}
	return nil
}

// A fresh gateway only indexes mock servers. Keep the total unknown until
// every live server has returned its catalog, including empty catalogs.
func (c *DoctorCmd) checkTools(ctx context.Context, gw *sandbox.Gateway, m *manifest.Manifest, r *doctorReport) {
	var names []string
	for name, srv := range m.UpstreamServers {
		if srv != nil && !strings.EqualFold(srv.Mode, "mock") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	complete := true
	for _, name := range names {
		if !c.Live {
			complete = false
			break
		}
		srv := m.UpstreamServers[name]
		checkCtx, cancel := context.WithTimeout(ctx, c.Timeout)
		rtt, err := gw.Pool().Ping(checkCtx, name)
		chk := doctorLiveCheck{Server: name, Transport: srv.Transport, Mode: srv.Mode, DurationMS: float64(rtt.Microseconds()) / 1000}
		if err == nil {
			if listErr := gw.EnsureServerIndexed(checkCtx, name); listErr != nil {
				err = fmt.Errorf("tools/list: %w", listErr)
			}
		}
		cancel()
		if err != nil {
			chk.Error = gw.RedactString(err.Error())
			r.Healthy = false
			complete = false
		} else {
			chk.OK = true
			chk.Tools = new(len(gw.Index().ListServerTools(name)))
		}
		r.LiveChecks = append(r.LiveChecks, chk)
	}
	classic, gateway := gw.EstimateTokenFootprint()
	r.GatewayTokens = gateway
	if complete {
		r.IndexedTools = new(gw.Index().Stats().Tools)
		r.ClassicTokens = classic
	}
}

func printDoctorReport(r doctorReport, _ *manifest.Manifest) {
	fmt.Println("mcpgw doctor")
	fmt.Println("============")
	if r.ManifestPath != "" || r.Servers > 0 || !r.ManifestValid {
		pathLabel := r.ManifestPath
		if pathLabel == "" {
			pathLabel = "(built-in mock manifest)"
		}
		if r.ManifestValid {
			catalog := "tool count unknown, run doctor --live"
			if r.IndexedTools != nil {
				catalog = fmt.Sprintf("%d indexed tools", *r.IndexedTools)
			} else if len(r.LiveChecks) > 0 {
				catalog = "tool discovery incomplete"
			}
			fmt.Printf("[PASS] Manifest: %s (%d servers, %s)\n", pathLabel, r.Servers, catalog)
			if r.GatewayTokens > 0 {
				if r.ClassicTokens > 0 {
					savings := 0.0
					if r.ClassicTokens > r.GatewayTokens {
						savings = float64(r.ClassicTokens-r.GatewayTokens) / float64(r.ClassicTokens) * 100
					}
					fmt.Printf("       O(1) Schema footprint: ~%d tokens (vs ~%d indexed classic, -%.1f%%)\n",
						r.GatewayTokens, r.ClassicTokens, savings)
				} else {
					fmt.Printf("       O(1) Schema footprint: ~%d tokens (2 tools: search_tools, execute)\n", r.GatewayTokens)
				}
			}
		} else {
			fmt.Printf("[FAIL] Manifest: %s\n", r.ManifestError)
		}
		if len(r.MissingEnvVars) > 0 {
			fmt.Printf("[WARN] Unset env placeholders: %s\n", strings.Join(r.MissingEnvVars, ", "))
		}
		for _, name := range r.MissingLogins {
			fmt.Printf("[WARN] No login stored for %s: run `mcpgw auth login %s`\n", name, name)
		}
		if r.LoginError != "" {
			fmt.Printf("[WARN] Cannot check stored logins: %s\n", r.LoginError)
		}
		if len(r.WithheldEnv) > 0 {
			fmt.Printf("[INFO] Variables kept from at least one stdio server (add to its inherit_env if it needs them): %s\n", strings.Join(r.WithheldEnv, ", "))
		}
	}

	if r.SelfTest != nil {
		status := "PASS"
		if !r.SelfTest.Passed {
			status = "FAIL"
		}
		fmt.Printf("[%s] 5-Step Code-Mode MCP Self-Test (%.2fms, %d tools, ~%d tokens)\n",
			status, r.SelfTest.TotalDurationMS, r.SelfTest.ToolCount, r.SelfTest.ToolsListTokens)
		for i, step := range r.SelfTest.Steps {
			st := "PASS"
			if !step.Passed {
				st = "FAIL"
			}
			fmt.Printf("       %d. [%s] %-26s (%.2fms) %s\n", i+1, st, step.Name, step.DurationMS, step.Detail)
		}
	}

	if len(r.LiveChecks) > 0 {
		fmt.Println("Live Upstream Health:")
		for _, chk := range r.LiveChecks {
			if chk.OK {
				fmt.Printf("  [PASS] %-20s (%s) %.2fms ping, %d tools\n", chk.Server, chk.Transport, chk.DurationMS, *chk.Tools)
			} else {
				fmt.Printf("  [FAIL] %-20s (%s) %.2fms: %s\n", chk.Server, chk.Transport, chk.DurationMS, chk.Error)
			}
		}
	}

	if sock, err := daemon.ExpandPath(daemon.DefaultSocketPath); err == nil {
		if _, statErr := os.Stat(sock); statErr == nil {
			fmt.Printf("[INFO] Shared daemon socket present: %s\n", sock)
		}
	}
}

// findWithheldEnvVars names the variables in environ that some live stdio server does not
// receive. It returns names only, because the values can be secrets.
func findWithheldEnvVars(m *manifest.Manifest, environ []string) []string {
	var withheld []string
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		for _, srv := range m.UpstreamServers {
			if srv == nil || srv.Transport != "stdio" || strings.EqualFold(srv.Mode, "mock") {
				continue
			}
			if _, declared := srv.Env[name]; !declared && !policy.ChildReceives(name, srv.InheritEnv) {
				withheld = append(withheld, name)
				break
			}
		}
	}
	slices.Sort(withheld)
	return withheld
}

// findMissingLogins names the servers that need "mcpgw auth login".
func findMissingLogins(ctx context.Context, m *manifest.Manifest) ([]string, error) {
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(m.UpstreamServers)) {
		srv := m.UpstreamServers[name]
		if !srv.UsesLogin() || strings.EqualFold(srv.Mode, "mock") {
			continue
		}
		entry, err := upstream.LoginEntry(ctx, name, *srv, policy.NewSecretResolver())
		if err != nil {
			return missing, fmt.Errorf("%s: %w", name, err)
		}
		stored, err := oauth.Stored(ctx, entry)
		if err != nil {
			return missing, err
		}
		if !stored {
			missing = append(missing, name)
		}
	}
	return missing, nil
}

func findMissingEnvVars(m *manifest.Manifest) []string {
	if m == nil {
		return nil
	}
	missingSet := make(map[string]struct{})
	checkRaw := func(raw string) {
		for _, match := range envPlaceholderRE.FindAllStringSubmatch(raw, -1) {
			name := match[1]
			if _, ok := os.LookupEnv(name); !ok {
				missingSet[name] = struct{}{}
			}
		}
	}
	for _, srv := range m.UpstreamServers {
		if srv == nil || strings.EqualFold(srv.Mode, "mock") {
			continue
		}
		// Expand skips escaped placeholders, and arguments also see the server's env block.
		var declared map[string]string
		expander := policy.Expander{Resolve: func(ref string) (string, error) {
			name := strings.TrimSuffix(strings.TrimPrefix(ref, "${"), "}")
			if _, ok := declared[name]; !ok {
				checkRaw(ref)
			}
			return "", nil
		}}
		_, _ = expander.Expand(srv.URL)
		declared = srv.Env
		_, args := srv.FullCommand()
		for _, v := range args {
			_, _ = expander.Expand(v)
		}
		for _, v := range srv.Env {
			checkRaw(v)
		}
		for _, name := range srv.InheritEnv {
			if name != policy.InheritAll {
				checkRaw("${" + name + "}")
			}
		}
		for _, v := range srv.Headers {
			checkRaw(v)
		}
		if srv.BearerTokenEnv != "" {
			if _, ok := os.LookupEnv(srv.BearerTokenEnv); !ok {
				missingSet[srv.BearerTokenEnv] = struct{}{}
			}
		}
		if auth := srv.EffectiveAuth(); auth != nil {
			checkRaw(auth.Token)
			if !srv.UsesLogin() { // Otherwise only "mcpgw auth login" reads it.
				checkRaw(auth.ClientSecret)
			}
			if auth.TokenEnv != "" {
				if _, ok := os.LookupEnv(auth.TokenEnv); !ok {
					missingSet[auth.TokenEnv] = struct{}{}
				}
			}
		}
	}
	if len(missingSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(missingSet))
	for k := range missingSet {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
