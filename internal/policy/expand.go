package policy

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// minScrubLength keeps very short values, such as "1" or "on", from blanking out
// unrelated text.
const minScrubLength = 4

var escapablePlaceholderRe = regexp.MustCompile(`\$?\$\{[A-Za-z_][A-Za-z0-9_]*\}`)

// Expander resolves the references in command arguments and URLs and remembers the values
// it substituted. Upstreams and net/http echo arguments and URLs in their errors, and
// pattern-based redaction cannot recognize an arbitrary secret.
//
// Remember and Redact may run concurrently, because access tokens change during a session.
type Expander struct {
	// Resolve returns the value of a ${NAME} or secret:// reference.
	Resolve func(ref string) (string, error)

	mu    sync.RWMutex
	scrub []string
}

// Expand resolves raw when it is a secret:// reference, and otherwise each ${NAME} in it.
// $${NAME} yields a literal ${NAME}.
func (e *Expander) Expand(raw string) (string, error) {
	if strings.HasPrefix(raw, secretSchemePrefix) {
		return e.resolve(raw)
	}
	var firstErr error
	out := escapablePlaceholderRe.ReplaceAllStringFunc(raw, func(ref string) string {
		if strings.HasPrefix(ref, "$$") {
			return ref[1:]
		}
		val, err := e.resolve(ref)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return val
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

func (e *Expander) resolve(ref string) (string, error) {
	val, err := e.Resolve(ref)
	if err != nil {
		return "", err
	}
	e.Remember(val)
	return val, nil
}

// Remember makes Redact hide val, for secrets that reach the output inside another value.
func (e *Expander) Remember(val string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, form := range echoedForms(val) {
		if len(form) >= minScrubLength && !slices.Contains(e.scrub, form) {
			e.scrub = append(e.scrub, form)
		}
	}
	// Longest first, so a value that contains another one is replaced whole.
	slices.SortStableFunc(e.scrub, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
}

// Redact replaces every value substituted by Expand with RedactedPlaceholder.
func (e *Expander) Redact(s string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, val := range e.scrub {
		s = strings.ReplaceAll(s, val, RedactedPlaceholder)
	}
	return s
}

// echoedForms lists the spellings of val that can appear in errors and logs.
func echoedForms(val string) []string {
	quoted := strconv.Quote(val)
	forms := []string{
		val,
		quoted[1 : len(quoted)-1],
		url.QueryEscape(val),
		url.PathEscape(val),
		(&url.URL{Path: val}).EscapedPath(),
	}
	if strings.Contains(val, "\n") {
		// Upstream stderr is forwarded line by line.
		for line := range strings.SplitSeq(val, "\n") {
			forms = append(forms, strings.TrimSpace(line))
		}
	}
	if scheme, credential, ok := strings.Cut(val, " "); ok && slices.Contains([]string{"bearer", "basic", "token"}, strings.ToLower(scheme)) {
		forms = append(forms, strings.TrimSpace(credential))
	}
	if u, err := url.Parse(val); err == nil && u.Host != "" {
		// net/http masks the password in its errors, so the whole URL no longer matches.
		password, _ := u.User.Password()
		forms = append(forms, u.String(), u.RawQuery, password, u.User.Username(), url.User(u.User.Username()).String())
		for _, params := range u.Query() {
			forms = append(forms, params...)
		}
		if u.Path != "/" {
			forms = append(forms, u.EscapedPath())
		}
	}
	return forms
}
