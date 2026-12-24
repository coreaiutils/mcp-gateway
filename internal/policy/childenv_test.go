package policy

import (
	"slices"
	"testing"
)

func TestChildEnv(t *testing.T) {
	environ := []string{"PATH=/bin", "LC_ALL=C", "https_proxy=http://p", "TOKEN=a=b", "PATH_TOKEN=x", "AWS_PROFILE=ro"}
	tests := []struct {
		name    string
		environ []string
		inherit []string
		want    []string
	}{
		{"base list", environ, nil, []string{"PATH=/bin", "LC_ALL=C", "https_proxy=http://p"}},
		{"named", environ, []string{"TOKEN", "UNSET"}, []string{"PATH=/bin", "LC_ALL=C", "https_proxy=http://p", "TOKEN=a=b"}},
		{"all", environ, []string{InheritAll}, environ},
		{"nothing left", []string{"TOKEN=a"}, nil, []string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ChildEnv(tc.environ, tc.inherit)
			if !slices.Equal(got, tc.want) {
				t.Errorf("ChildEnv = %q, want %q", got, tc.want)
			}
			if got == nil {
				t.Error("ChildEnv returned nil, which exec.Cmd treats as the full environment")
			}
		})
	}
}
