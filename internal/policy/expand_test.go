package policy

import (
	"errors"
	"strings"
	"testing"
)

func TestExpander(t *testing.T) {
	values := map[string]string{
		"${TOKEN}":         `s3cr et/"value"`,
		"${SHORT}":         "on",
		"${NESTED}":        "${TOKEN}",
		"${PEM}":           "line-one\nline-two",
		"${HEADER}":        "Bearer header-secret",
		"${ENDPOINT}":      "https://user-secret:hunter22@example.com/private-path?t=query-secret",
		"secret://opq/key": "opq-value",
	}
	newExpander := func() *Expander {
		return &Expander{Resolve: func(ref string) (string, error) {
			if val, ok := values[ref]; ok {
				return val, nil
			}
			return "", errors.New("unset " + ref)
		}}
	}

	for raw, want := range map[string]string{
		"--key=${TOKEN}":           `--key=s3cr et/"value"`,
		"secret://opq/key":         "opq-value",
		"$${TOKEN} ${SHORT}":       "${TOKEN} on",
		"${NESTED}":                "${TOKEN}",
		"plain $TOKEN ${not-name}": "plain $TOKEN ${not-name}",
	} {
		if got, err := newExpander().Expand(raw); err != nil || got != want {
			t.Errorf("Expand(%q) = %q, %v, want %q", raw, got, err, want)
		}
	}
	if got, err := newExpander().Expand("${TOKEN}${MISSING}"); err == nil || got != "" {
		t.Errorf("Expand with an unset variable = %q, %v, want an error and no value", got, err)
	}

	e := newExpander()
	if _, err := e.Expand("${TOKEN} ${SHORT} ${PEM} ${HEADER} ${ENDPOINT}"); err != nil {
		t.Fatal(err)
	}
	for _, echoed := range []string{
		`raw s3cr et/"value"`, `quoted s3cr et/\"value\"`, "query s3cr+et%2F%22value%22", "path s3cr%20et/%22value%22",
		"stderr line-two", `Post "https://user-secret:***@example.com/private-path?t=query-secret"`,
		"rejected query-secret", "rejected header-secret",
	} {
		got := e.Redact(echoed)
		for _, leak := range []string{"s3cr", "value", "line-two", "query-secret", "user-secret", "header-secret", "private-path"} {
			if strings.Contains(got, leak) {
				t.Errorf("Redact(%q) = %q, leaks %q", echoed, got, leak)
			}
		}
	}
	if got := e.Redact("connection refused"); got != "connection refused" {
		t.Errorf("a short value blanked unrelated text: %q", got)
	}
}
