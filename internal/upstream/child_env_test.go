package upstream

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/coreaiutils/mcp-gateway/internal/manifest"
)

func TestStdioChildReceivesOnlyAllowedEnvironment(t *testing.T) {
	t.Setenv("DEMO_OTHER_TOKEN", "other-service-token")
	t.Setenv("DEMO_SHARED", "shared")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")

	tests := []struct {
		name    string
		server  manifest.UpstreamServer
		want    []string
		exclude []string
	}{
		{
			name:    "default",
			want:    []string{"HTTPS_PROXY=http://proxy.invalid:3128", "PATH=" + os.Getenv("PATH")},
			exclude: []string{"DEMO_OTHER_TOKEN", "DEMO_SHARED"},
		},
		{
			name:    "inherited by name",
			server:  manifest.UpstreamServer{InheritEnv: []string{"DEMO_SHARED"}},
			want:    []string{"DEMO_SHARED=shared"},
			exclude: []string{"DEMO_OTHER_TOKEN"},
		},
		{
			name:   "inherited in full",
			server: manifest.UpstreamServer{InheritEnv: []string{"*"}},
			want:   []string{"DEMO_SHARED=shared", "DEMO_OTHER_TOKEN=other-service-token"},
		},
		{
			name:    "env block reads the gateway environment",
			server:  manifest.UpstreamServer{Env: map[string]string{"TOKEN": "${DEMO_OTHER_TOKEN}"}},
			want:    []string{"TOKEN=other-service-token"},
			exclude: []string{"DEMO_OTHER_TOKEN", "DEMO_SHARED"},
		},
		{
			name:    "args read the gateway environment",
			server:  manifest.UpstreamServer{Args: []string{"${DEMO_OTHER_TOKEN}"}},
			want:    []string{"arg=other-service-token"},
			exclude: []string{"DEMO_OTHER_TOKEN", "DEMO_SHARED"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "env")
			srv := tc.server
			srv.Transport, srv.Mode = "stdio", "live"
			srv.Command = manifest.CommandList{"/bin/sh", "-c", `{ env; echo "arg=$1"; } > "$0"`, out}
			pool := NewPool(map[string]manifest.UpstreamServer{"child": srv})
			t.Cleanup(func() { _ = pool.Close() })

			// The child records its environment and exits without speaking MCP.
			_, _ = pool.ListTools(t.Context(), "child")

			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Split(string(data), "\n")
			for _, entry := range tc.want {
				if !slices.Contains(got, entry) {
					name, _, _ := strings.Cut(entry, "=")
					t.Errorf("child is missing the expected %s", name)
				}
			}
			for _, name := range tc.exclude {
				if slices.ContainsFunc(got, func(e string) bool { return strings.HasPrefix(e, name+"=") }) {
					t.Errorf("child received %s", name)
				}
			}
		})
	}
}

func TestInheritEnvChangeReconnects(t *testing.T) {
	a := manifest.UpstreamServer{Transport: "stdio", Mode: "live", Command: manifest.CommandList{"demo"}}
	b := cloneUpstreamConfig(a)
	b.InheritEnv = []string{"DEMO_SHARED"}
	if sameConnectionConfig(a, b) {
		t.Error("a server with a new inherit_env kept its old process")
	}
}
