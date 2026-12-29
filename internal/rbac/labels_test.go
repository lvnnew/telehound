package rbac

import "testing"

func TestMatchLabels(t *testing.T) {
	tests := []struct {
		name     string
		selector map[string][]string
		target   map[string]string
		want     bool
	}{
		{
			name:     "empty selector",
			selector: map[string][]string{},
			target:   map[string]string{"env": "prod"},
			want:     false,
		},
		{
			name:     "wildcard star colon star",
			selector: map[string][]string{"*": {"*"}},
			target:   map[string]string{},
			want:     true,
		},
		{
			name:     "exact match",
			selector: map[string][]string{"env": {"prod"}},
			target:   map[string]string{"env": "prod", "team": "eng"},
			want:     true,
		},
		{
			name:     "missing key",
			selector: map[string][]string{"env": {"prod"}},
			target:   map[string]string{"team": "eng"},
			want:     false,
		},
		{
			name:     "value wildcard",
			selector: map[string][]string{"env": {"*"}},
			target:   map[string]string{"env": "anything"},
			want:     true,
		},
		{
			name:     "regex anchor",
			selector: map[string][]string{"env": {"^prod$"}},
			target:   map[string]string{"env": "prod"},
			want:     true,
		},
		{
			name:     "regex no match",
			selector: map[string][]string{"env": {"^prod$"}},
			target:   map[string]string{"env": "production"},
			want:     false,
		},
		{
			name:     "exact not glob",
			selector: map[string][]string{"env": {"prod-*"}},
			target:   map[string]string{"env": "prod-us"},
			want:     false,
		},
		{
			name:     "multiple values or",
			selector: map[string][]string{"env": {"staging", "prod"}},
			target:   map[string]string{"env": "staging"},
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := MatchLabels(tt.selector, tt.target)
			if got != tt.want {
				t.Fatalf("MatchLabels() = %v, want %v", got, tt.want)
			}
		})
	}
}
