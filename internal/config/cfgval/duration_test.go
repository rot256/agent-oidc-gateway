package cfgval

import (
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestDurationYAML(t *testing.T) {
	for _, tt := range []struct {
		input string
		want  time.Duration
	}{
		{"30d", 720 * time.Hour},
		{"1.5d", 36 * time.Hour},
		{"-1d", -24 * time.Hour},
		{"2h30m", 150 * time.Minute},
		{"0", 0},
	} {
		var got Duration
		if err := yaml.Unmarshal([]byte(tt.input), &got); err != nil || got.Std() != tt.want {
			t.Errorf("%s: got %s, %v, want %s", tt.input, got.Std(), err, tt.want)
		}
	}
	for _, input := range []string{"1h2d", "106752d", "-106752d", "d", "[1d]"} {
		var got Duration
		if err := yaml.Unmarshal([]byte(input), &got); err == nil {
			t.Errorf("%s: got %s, want an error", input, got.Std())
		}
	}
}
