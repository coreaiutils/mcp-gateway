package discover

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/coreaiutils/mcp-gateway/internal/policy"
)

var (
	assignmentRe  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=(.+)$`)
	headerRe      = regexp.MustCompile(`(?s)^([A-Za-z][A-Za-z0-9-]*):(.+)$`)
	bearerRe      = regexp.MustCompile(`(?is)^(\s*bearer\s+)(.*?)(\s*)$`)
	authSchemeRe  = regexp.MustCompile(`(?i)^\s*(?:bearer|basic|token)\s`)
	embeddedURLRe = regexp.MustCompile("[A-Za-z][A-Za-z0-9+.-]*://[^\\s\"'<>`]+")
	optionRe      = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9_.-]*(?:=.*)?$`)
	referenceRe   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-)?\}`)
)

// secretNameWords are the final words that mark a flag, query parameter, header, or
// variable name as secret. Matching only the final word keeps names such as
// --token-file, --auth-type, and --max-tokens literal.
var secretNameWords = []string{
	"apikey", "auth", "authorization", "bearer", "cookie", "credential", "credentials",
	"key", "pass", "passwd", "password", "pat", "pwd", "secret", "token",
}

// secretSanitizer replaces literal secrets of one server with ${VAR} placeholders.
// Resolving the placeholders to the replaced literals reproduces the original text.
type secretSanitizer struct {
	server   string
	values   map[string]string   // placeholder variable -> literal it replaced
	reserved map[string]struct{} // variables that already have another meaning
}

func newSecretSanitizer(server string) *secretSanitizer {
	return &secretSanitizer{server: server, values: make(map[string]string), reserved: make(map[string]struct{})}
}

// reserveReferences keeps the variables referenced by val from being assigned to a literal.
func (s *secretSanitizer) reserveReferences(val string) {
	for _, match := range referenceRe.FindAllStringSubmatch(val, -1) {
		s.reserved[match[1]] = struct{}{}
	}
}

// placeholder returns ${key}, adding a numeric suffix when key is reserved or already
// stands for a different literal.
func (s *secretSanitizer) placeholder(key, literal string) string {
	name := key
	for n := 2; ; n++ {
		_, reserved := s.reserved[name]
		prev, taken := s.values[name]
		if !reserved && (!taken || prev == literal) {
			break
		}
		name = fmt.Sprintf("%s_%d", key, n)
	}
	s.values[name] = literal
	return "${" + name + "}"
}

// scoped returns a placeholder whose variable is prefixed with the server name.
func (s *secretSanitizer) scoped(name, literal string) string {
	key := strings.ToUpper(SanitizeIdentifier(s.server + "_" + strings.TrimLeft(name, "-")))
	return s.placeholder(key, literal)
}

func (s *secretSanitizer) args(args []string) []string {
	out := slices.Clone(args)
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if !strings.HasPrefix(arg, "-") {
			out[i] = s.value(fmt.Sprintf("arg_%d", i+1), arg)
			continue
		}
		if flag, val, inline := strings.Cut(arg, "="); inline {
			out[i] = flag + "=" + s.value(flag, val)
			continue
		}
		if (isSecretName(arg) || isHeaderFlag(arg)) && i+1 < len(out) && !isNextOption(out[i+1]) {
			i++
			out[i] = s.value(arg, out[i])
		}
	}
	return out
}

// value sanitizes val, which was passed under name (a flag, variable, or positional label).
func (s *secretSanitizer) value(name, val string) string {
	if val == "" || isReference(val) {
		return val
	}
	if isSecretName(name) {
		return s.scoped(name, val)
	}
	if m := assignmentRe.FindStringSubmatch(val); m != nil && isSecretName(m[1]) {
		if isReference(m[2]) {
			return val
		}
		return m[1] + "=" + s.scoped(m[1], m[2])
	}
	if m := headerRe.FindStringSubmatch(val); m != nil && (isSecretName(m[1]) || isHeaderFlag(name) && looksLikeSecretHeader(m[1], strings.TrimSpace(m[2]))) {
		if isReference(m[2]) || strings.TrimSpace(m[2]) == "" {
			return val
		}
		return m[1] + ":" + s.header(m[1], m[2])
	}
	return s.text(name, val)
}

// header sanitizes a secret header value, keeping surrounding space and the Bearer scheme.
func (s *secretSanitizer) header(name, val string) string {
	if m := bearerRe.FindStringSubmatch(val); m != nil && m[2] != "" {
		return m[1] + s.scoped("token", m[2]) + m[3]
	}
	trimmed := strings.TrimSpace(val)
	before, after, _ := strings.Cut(val, trimmed)
	return before + s.scoped(name, trimmed) + after
}

// text sanitizes the URLs and known token formats inside val.
func (s *secretSanitizer) text(name, val string) string {
	val = embeddedURLRe.ReplaceAllStringFunc(val, func(raw string) string { return s.url(name, raw) })
	return s.knownFormat(name, val)
}

// url sanitizes each component of raw. It edits the string in place because
// url.URL.String would percent-encode the placeholders.
func (s *secretSanitizer) url(name, raw string) string {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || scheme == "secret" {
		return raw
	}
	rest, fragment, hasFragment := strings.Cut(rest, "#")
	base, query, hasQuery := strings.Cut(rest, "?")
	authority, path, hasPath := strings.Cut(base, "/")

	if userinfo, host, ok := strings.CutLast(authority, "@"); ok {
		user, password, hasPassword := strings.Cut(userinfo, ":")
		authority = s.knownFormat("user", user)
		if hasPassword {
			if password != "" && !isReference(password) {
				password = s.scoped("password", password)
			}
			authority += ":" + password
		}
		authority += "@" + host
	}

	out := scheme + "://" + authority
	if hasPath {
		out += "/" + s.knownFormat(name, path)
	}
	if hasQuery {
		params := strings.Split(query, "&")
		for i, param := range params {
			params[i] = s.queryParam(name, param)
		}
		out += "?" + strings.Join(params, "&")
	}
	if hasFragment {
		out += "#" + s.knownFormat(name, fragment)
	}
	return out
}

func (s *secretSanitizer) queryParam(name, param string) string {
	key, val, ok := strings.Cut(param, "=")
	if !ok || val == "" || isReference(val) {
		return s.knownFormat(name, param)
	}
	decoded, err := url.QueryUnescape(key)
	if err != nil {
		decoded = key
	}
	if isSecretName(decoded) {
		return key + "=" + s.scoped(decoded, val)
	}
	return key + "=" + s.knownFormat(decoded, val)
}

// knownFormat replaces the spans of val that the policy redactor recognizes as secrets.
// References are skipped, so a placeholder never hides a literal next to it.
func (s *secretSanitizer) knownFormat(name, val string) string {
	var b strings.Builder
	last := 0
	for _, loc := range referenceRe.FindAllStringIndex(val, -1) {
		b.WriteString(s.knownFormatLiteral(name, val[last:loc[0]]))
		b.WriteString(val[loc[0]:loc[1]])
		last = loc[1]
	}
	b.WriteString(s.knownFormatLiteral(name, val[last:]))
	return b.String()
}

func (s *secretSanitizer) knownFormatLiteral(name, val string) string {
	redacted := policy.DefaultRedactor().RedactString(val)
	if redacted == val {
		return val
	}
	prefix, _, _ := strings.Cut(redacted, policy.RedactedPlaceholder)
	// A dollar sign before the placeholder would turn it into an escaped literal.
	prefix = strings.TrimRight(prefix, "$")
	_, suffix, _ := strings.CutLast(redacted, policy.RedactedPlaceholder)
	return prefix + s.scoped(name, val[len(prefix):len(val)-len(suffix)]) + suffix
}

// isReference reports whether val only refers to secrets stored elsewhere: a secret:// URI
// or ${VAR} references, optionally joined by punctuation or preceded by an auth scheme.
func isReference(val string) bool {
	if strings.HasPrefix(val, "secret://") {
		return true
	}
	rest := referenceRe.ReplaceAllString(val, "")
	if rest == val {
		return false
	}
	rest = authSchemeRe.ReplaceAllString(rest, "")
	return strings.Trim(rest, " \t:/.,_-@") == ""
}

func isHeaderFlag(name string) bool {
	return name == "-H" || name == "--header" || name == "--headers"
}

// isNextOption reports whether next starts another option instead of being the value of a
// secret flag. A single-dash word counts as a value: an unneeded placeholder is visible to
// the user, while a leaked password is not.
func isNextOption(next string) bool {
	if next == "-" || next == "--" {
		return true
	}
	if strings.HasPrefix(next, "-") && !strings.HasPrefix(next, "--") && len(next) > 2 {
		return false
	}
	return optionRe.MatchString(next)
}

func isSecretName(name string) bool {
	last := lastWord(name)
	return slices.Contains(secretNameWords, last) ||
		strings.HasSuffix(last, "token") || strings.HasSuffix(last, "secret") || strings.HasSuffix(last, "password")
}

// lastWord returns the lowercase final word of a kebab, snake, dotted, or camelCase name.
func lastWord(name string) string {
	runes := []rune(strings.TrimRightFunc(name, func(r rune) bool { return !unicode.IsLetter(r) }))
	start := len(runes)
	for start > 0 && unicode.IsLetter(runes[start-1]) {
		start--
		if start > 0 && unicode.IsUpper(runes[start]) && unicode.IsLower(runes[start-1]) {
			break
		}
	}
	return strings.ToLower(string(runes[start:]))
}
