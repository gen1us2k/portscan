package main

import (
	"testing"
	"time"
)

func TestAgeString(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "0m"},
		{29 * time.Second, "0m"},
		{30 * time.Second, "1m"},
		{time.Minute, "1m"},
		{59 * time.Minute, "59m"},
		{time.Hour, "1h 0m"},
		{time.Hour + 30*time.Minute, "1h 30m"},
		{3*time.Hour + 12*time.Minute, "3h 12m"},
		{24 * time.Hour, "24h 0m"},
	}
	for _, tt := range tests {
		t.Run(tt.d.String(), func(t *testing.T) {
			if got := ageString(tt.d); got != tt.want {
				t.Errorf("ageString(%s) = %q, want %q", tt.d, got, tt.want)
			}
		})
	}
}
