package cvss4

import (
	"encoding/json"
	"os"
	"testing"
)

// These 41 vectors failed when interpolation multiplied before dividing.
// Expected scores were independently checked with the pinned FIRST calculator.
func TestReferenceRoundingRegressions(t *testing.T) {
	data, err := os.ReadFile("testdata/reference-rounding.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Vector string  `json:"vector"`
		Score  float64 `json:"score"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 41 {
		t.Fatalf("expected 41 regression vectors, got %d", len(cases))
	}
	for _, tt := range cases {
		t.Run(tt.Vector, func(t *testing.T) {
			got, err := ParseAndScore(tt.Vector)
			if err != nil {
				t.Fatal(err)
			}
			if got.Score != tt.Score {
				t.Errorf("score = %.1f, want %.1f", got.Score, tt.Score)
			}
		})
	}
}

func TestParseAndScoreOfficialExamples(t *testing.T) {
	tests := []struct {
		name, vector, nomenclature string
		score                      float64
	}{
		{
			name:         "base example local privileged impact",
			vector:       "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			score:        7.3,
			nomenclature: "CVSS-B",
		},
		{
			name:         "base with threat",
			vector:       "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U",
			score:        5.2,
			nomenclature: "CVSS-BT",
		},
		{
			name:         "environmental only",
			vector:       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/CR:H/IR:L/AR:L/MAV:N/MAC:H/MVC:H/MVI:L/MVA:L",
			score:        8.1,
			nomenclature: "CVSS-BE",
		},
		{
			name:         "subsequent system impact",
			vector:       "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
			score:        6.9,
			nomenclature: "CVSS-B",
		},
		{
			name:         "combined environmental overrides",
			vector:       "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P/MAC:L/MAT:N/MVC:N/MVI:N/MVA:L",
			score:        5.5,
			nomenclature: "CVSS-BTE",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAndScore(tt.vector)
			if err != nil {
				t.Fatalf("ParseAndScore() error = %v", err)
			}
			if got.Score != tt.score {
				t.Errorf("Score = %.1f, want %.1f", got.Score, tt.score)
			}
			if got.Nomenclature != tt.nomenclature {
				t.Errorf("Nomenclature = %q, want %q", got.Nomenclature, tt.nomenclature)
			}
			if got.Vector != tt.vector {
				t.Errorf("Vector = %q, want original vector %q", got.Vector, tt.vector)
			}
		})
	}
}

func TestSupplementalMetricsDoNotChangeScore(t *testing.T) {
	base := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N"
	withSupplemental := base + "/S:P/AU:Y/R:A/V:D/RE:H/U:Red"
	baseResult, err := ParseAndScore(base)
	if err != nil {
		t.Fatal(err)
	}
	supplementalResult, err := ParseAndScore(withSupplemental)
	if err != nil {
		t.Fatal(err)
	}
	if supplementalResult.Score != baseResult.Score {
		t.Errorf("supplemental metrics changed score from %.1f to %.1f", baseResult.Score, supplementalResult.Score)
	}
	if supplementalResult.Nomenclature != "CVSS-B" {
		t.Errorf("supplemental metrics changed nomenclature to %q", supplementalResult.Nomenclature)
	}
}

func TestNoImpactScoresZero(t *testing.T) {
	vector := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
	got, err := ParseAndScore(vector)
	if err != nil {
		t.Fatal(err)
	}
	if got.Score != 0 {
		t.Errorf("Score = %.1f, want 0", got.Score)
	}
}

func TestParseRejectsInvalidVectors(t *testing.T) {
	base := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	tests := []struct {
		name, vector string
	}{
		{"wrong version", "CVSS:3.1" + base[len("CVSS:4.0"):]},
		{"missing base", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N"},
		{"unknown metric", base + "/ZZ:N"},
		{"invalid metric value", "CVSS:4.0/AV:X" + base[len("CVSS:4.0/AV:N"):]},
		{"duplicate metric", base + "/AV:N"},
		{"out of order", "CVSS:4.0/AC:L/AV:N" + base[len("CVSS:4.0/AV:N/AC:L"):]},
		{"whitespace", base + " "},
		{"bad component", base + "/E"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseAndScore(tt.vector); err == nil {
				t.Fatalf("ParseAndScore(%q) succeeded, want error", tt.vector)
			}
		})
	}
}
