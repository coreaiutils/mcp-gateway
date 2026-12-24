package policy

import (
	"slices"
	"strings"
)

// InheritAll in a server's inherit_env passes the whole gateway environment to the child.
const InheritAll = "*"

// baseChildEnv lists what programs need to start, find the user's files, and reach the network.
// Credentials and per-tool settings stay out: a server that needs one has to name it.
var baseChildEnv = []string{
	"HOME", "LOGNAME", "PATH", "SHELL", "TERM", "TMPDIR", "TZ", "USER",
	"LANG", // LC_* is matched by prefix.
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA",
}

// ChildEnv returns the entries of environ that a stdio server receives: the base list plus
// the names in inherit.
func ChildEnv(environ, inherit []string) []string {
	// Never nil, because exec.Cmd reads a nil Env as "inherit everything".
	out := make([]string, 0, len(environ))
	for _, entry := range environ {
		if name, _, ok := strings.Cut(entry, "="); ok && ChildReceives(name, inherit) {
			out = append(out, entry)
		}
	}
	return out
}

// ChildReceives reports whether ChildEnv keeps the variable called name.
func ChildReceives(name string, inherit []string) bool {
	return slices.Contains(inherit, InheritAll) ||
		slices.Contains(inherit, name) ||
		slices.Contains(baseChildEnv, name) ||
		strings.HasPrefix(name, "LC_")
}
