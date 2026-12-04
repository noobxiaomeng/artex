// Copyright FIRST, Red Hat, and contributors
// SPDX-License-Identifier: BSD-2-Clause
//
// The scoring tables and macrovector scoring method are adapted from the
// FIRSTdotorg/cvss-v4-calculator project at commit
// c5b0d409ae9f57c44264c6ce5f27d89298e1d32a.
//
// Package cvss4 parses and scores CVSS v4.0 vectors using the FIRST method.
// It is intentionally independent of ARTEX's policy severity classification.
package cvss4

import (
	"fmt"
	"math"
	"strings"
)

// Result contains the validated input vector, its CVSS v4.0 score, and the
// nomenclature describing the metric groups explicitly supplied.
type Result struct {
	Vector       string  `json:"vector"`
	Score        float64 `json:"score"`
	Nomenclature string  `json:"nomenclature"`
}

type metricSpec struct {
	values []string
	group  string
}

var metricOrder = []string{
	"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
	"E",
	"CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
	"S", "AU", "R", "V", "RE", "U",
}

var metricSpecs = map[string]metricSpec{
	"AV":  {[]string{"N", "A", "L", "P"}, "base"},
	"AC":  {[]string{"L", "H"}, "base"},
	"AT":  {[]string{"N", "P"}, "base"},
	"PR":  {[]string{"N", "L", "H"}, "base"},
	"UI":  {[]string{"N", "P", "A"}, "base"},
	"VC":  {[]string{"H", "L", "N"}, "base"},
	"VI":  {[]string{"H", "L", "N"}, "base"},
	"VA":  {[]string{"H", "L", "N"}, "base"},
	"SC":  {[]string{"H", "L", "N"}, "base"},
	"SI":  {[]string{"H", "L", "N"}, "base"},
	"SA":  {[]string{"H", "L", "N"}, "base"},
	"E":   {[]string{"X", "A", "P", "U"}, "threat"},
	"CR":  {[]string{"X", "H", "M", "L"}, "environmental"},
	"IR":  {[]string{"X", "H", "M", "L"}, "environmental"},
	"AR":  {[]string{"X", "H", "M", "L"}, "environmental"},
	"MAV": {[]string{"X", "N", "A", "L", "P"}, "environmental"},
	"MAC": {[]string{"X", "L", "H"}, "environmental"},
	"MAT": {[]string{"X", "N", "P"}, "environmental"},
	"MPR": {[]string{"X", "N", "L", "H"}, "environmental"},
	"MUI": {[]string{"X", "N", "P", "A"}, "environmental"},
	"MVC": {[]string{"X", "H", "L", "N"}, "environmental"},
	"MVI": {[]string{"X", "H", "L", "N"}, "environmental"},
	"MVA": {[]string{"X", "H", "L", "N"}, "environmental"},
	"MSC": {[]string{"X", "H", "L", "N"}, "environmental"},
	"MSI": {[]string{"X", "S", "H", "L", "N"}, "environmental"},
	"MSA": {[]string{"X", "S", "H", "L", "N"}, "environmental"},
	"S":   {[]string{"X", "N", "P"}, "supplemental"},
	"AU":  {[]string{"X", "N", "Y"}, "supplemental"},
	"R":   {[]string{"X", "A", "U", "I"}, "supplemental"},
	"V":   {[]string{"X", "D", "C"}, "supplemental"},
	"RE":  {[]string{"X", "L", "M", "H"}, "supplemental"},
	"U":   {[]string{"X", "Clear", "Green", "Amber", "Red"}, "supplemental"},
}

// ParseAndScore validates a canonical CVSS:4.0 vector and calculates its
// score using the official macrovector algorithm. Supplemental metrics are
// validated and preserved in Vector but do not affect the score.
func ParseAndScore(vector string) (Result, error) {
	metrics, err := parseVector(vector)
	if err != nil {
		return Result{}, err
	}
	score, err := calculate(metrics)
	if err != nil {
		return Result{}, err
	}

	nomenclature := "CVSS-B"
	if metrics["E"] != "" && metrics["E"] != "X" {
		nomenclature += "T"
	}
	for _, key := range metricOrder[12:26] {
		if value := metrics[key]; value != "" && value != "X" {
			nomenclature += "E"
			break
		}
	}
	return Result{Vector: vector, Score: score, Nomenclature: nomenclature}, nil
}

func parseVector(vector string) (map[string]string, error) {
	if vector == "" || strings.TrimSpace(vector) != vector {
		return nil, fmt.Errorf("invalid CVSS v4.0 vector: empty value or surrounding whitespace")
	}
	parts := strings.Split(vector, "/")
	if parts[0] != "CVSS:4.0" {
		return nil, fmt.Errorf("invalid CVSS v4.0 vector prefix %q", parts[0])
	}
	if len(parts) < 12 {
		return nil, fmt.Errorf("CVSS v4.0 vector must include all 11 Base metrics")
	}
	values := make(map[string]string, len(parts)-1)
	lastOrder := -1
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if !ok || key == "" || value == "" || strings.Contains(value, ":") {
			return nil, fmt.Errorf("invalid metric component %q", part)
		}
		if _, duplicate := values[key]; duplicate {
			return nil, fmt.Errorf("duplicate CVSS metric %q", key)
		}
		spec, known := metricSpecs[key]
		if !known {
			return nil, fmt.Errorf("unknown CVSS v4.0 metric %q", key)
		}
		order := metricIndex(key)
		if order <= lastOrder {
			return nil, fmt.Errorf("CVSS metric %q is out of canonical order", key)
		}
		lastOrder = order
		if !contains(spec.values, value) {
			return nil, fmt.Errorf("invalid value %q for CVSS metric %q", value, key)
		}
		values[key] = value
	}
	for _, key := range metricOrder[:11] {
		if values[key] == "" {
			return nil, fmt.Errorf("missing required CVSS Base metric %q", key)
		}
	}
	return values, nil
}

func calculate(m map[string]string) (float64, error) {
	impacts := []string{"VC", "VI", "VA", "SC", "SI", "SA"}
	allNone := true
	for _, key := range impacts {
		if metric(m, key) != "N" {
			allNone = false
			break
		}
	}
	if allNone {
		return 0, nil
	}

	macro := macroVector(m)
	baseScore, ok := scoreLookup[macro]
	if !ok {
		return 0, fmt.Errorf("CVSS vector maps to unsupported macrovector %s", macro)
	}

	lowers := lowerMacroScores(macro)
	maxVectors := composedMaxVectors(macro)
	var maxVector map[string]string
	for _, candidate := range maxVectors {
		if distances(m, candidate) != nil {
			maxVector = candidate
			break
		}
	}
	if maxVector == nil {
		return 0, fmt.Errorf("cannot compose highest-severity vector for macrovector %s", macro)
	}
	d := distances(m, maxVector)

	maxSeverity := []float64{
		map[int]float64{0: 1, 1: 4, 2: 5}[digit(macro, 0)],
		map[int]float64{0: 1, 1: 2}[digit(macro, 1)],
		0,
		map[int]float64{0: 6, 1: 5, 2: 4}[digit(macro, 3)],
		1,
	}
	switch digit(macro, 2) {
	case 0:
		if digit(macro, 5) == 0 {
			maxSeverity[2] = 7
		} else {
			maxSeverity[2] = 6
		}
	case 1:
		maxSeverity[2] = 8
	case 2:
		maxSeverity[2] = 10
	}

	currentDistance := []float64{
		d["AV"] + d["PR"] + d["UI"],
		d["AC"] + d["AT"],
		d["VC"] + d["VI"] + d["VA"] + d["CR"] + d["IR"] + d["AR"],
		d["SC"] + d["SI"] + d["SA"],
		0,
	}
	available := make([]float64, len(lowers))
	for i, lower := range lowers {
		available[i] = lowerScore(lower, baseScore)
	}
	var total float64
	var count int
	for i, diff := range available {
		if math.IsNaN(diff) {
			continue
		}
		count++
		if i == 4 {
			continue
		}
		depth := maxSeverity[i] * 0.1
		if depth <= 0 {
			return 0, fmt.Errorf("invalid severity depth in macrovector %s", macro)
		}
		// Match the reference calculator's evaluation order. Dividing the
		// distance first matters at one-decimal rounding boundaries.
		proportion := currentDistance[i] / depth
		// The conversion also prevents a fused multiply-add on architectures
		// that support it: the reference rounds the product before adding it.
		total += float64(diff * proportion)
	}
	if count > 0 {
		baseScore -= total / float64(count)
	}
	if baseScore < 0 {
		baseScore = 0
	}
	if baseScore > 10 {
		baseScore = 10
	}
	return math.Round(baseScore*10) / 10, nil
}

func metric(m map[string]string, key string) string {
	v := m[key]
	if v == "" {
		switch key {
		case "E":
			return "A"
		case "CR", "IR", "AR":
			return "H"
		default:
			return "X"
		}
	}
	if key == "E" && v == "X" {
		return "A"
	}
	if (key == "CR" || key == "IR" || key == "AR") && v == "X" {
		return "H"
	}
	modified := "M" + key
	if mv := m[modified]; mv != "" && mv != "X" {
		return mv
	}
	return v
}

func macroVector(m map[string]string) string {
	av, pr, ui := metric(m, "AV"), metric(m, "PR"), metric(m, "UI")
	eq1 := 2
	if av == "N" && pr == "N" && ui == "N" {
		eq1 = 0
	} else if (av == "N" || pr == "N" || ui == "N") && av != "P" {
		eq1 = 1
	}
	eq2 := 1
	if metric(m, "AC") == "L" && metric(m, "AT") == "N" {
		eq2 = 0
	}
	vc, vi, va := metric(m, "VC"), metric(m, "VI"), metric(m, "VA")
	eq3 := 2
	if vc == "H" && vi == "H" {
		eq3 = 0
	} else if vc == "H" || vi == "H" || va == "H" {
		eq3 = 1
	}
	eq4 := 2
	if metric(m, "MSI") == "S" || metric(m, "MSA") == "S" {
		eq4 = 0
	} else if metric(m, "SC") == "H" || metric(m, "SI") == "H" || metric(m, "SA") == "H" {
		eq4 = 1
	}
	eq5 := 0
	switch metric(m, "E") {
	case "P":
		eq5 = 1
	case "U":
		eq5 = 2
	}
	eq6 := 1
	if (metric(m, "CR") == "H" && vc == "H") || (metric(m, "IR") == "H" && vi == "H") || (metric(m, "AR") == "H" && va == "H") {
		eq6 = 0
	}
	return fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6)
}

func lowerMacroScores(macro string) [5]float64 {
	var keys [5]string
	keys[0] = replaceDigit(macro, 0, digit(macro, 0)+1)
	keys[1] = replaceDigit(macro, 1, digit(macro, 1)+1)
	eq3, eq6 := digit(macro, 2), digit(macro, 5)
	switch {
	case eq3 == 1 && eq6 == 1:
		keys[2] = replaceDigit(macro, 2, 2)
	case eq3 == 0 && eq6 == 1:
		keys[2] = replaceDigit(macro, 2, 1)
	case eq3 == 1 && eq6 == 0:
		keys[2] = replaceDigit(macro, 5, 1)
	case eq3 == 0 && eq6 == 0:
		left := replaceDigit(macro, 5, 1)
		right := replaceDigit(macro, 2, 1)
		ls, lok := scoreLookup[left]
		rs, rok := scoreLookup[right]
		if lok && (!rok || ls >= rs) {
			keys[2] = left
		} else {
			keys[2] = right
		}
	default:
		keys[2] = replaceDigit(macro, 2, eq3+1)
		keys[2] = replaceDigit(keys[2], 5, eq6+1)
	}
	keys[3] = replaceDigit(macro, 3, digit(macro, 3)+1)
	keys[4] = replaceDigit(macro, 4, digit(macro, 4)+1)
	var scores [5]float64
	for i, key := range keys {
		scores[i] = math.NaN()
		if score, ok := scoreLookup[key]; ok {
			scores[i] = score
		}
	}
	return scores
}

var maxComposed = map[int]map[int][]string{
	1: {0: {"AV:N/PR:N/UI:N/"}, 1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"}, 2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"}},
	2: {0: {"AC:L/AT:N/"}, 1: {"AC:H/AT:N/", "AC:L/AT:P/"}},
	4: {0: {"SC:H/SI:S/SA:S/"}, 1: {"SC:H/SI:H/SA:H/"}, 2: {"SC:L/SI:L/SA:L/"}},
	5: {0: {"E:A/"}, 1: {"E:P/"}, 2: {"E:U/"}},
}

var eq3Composed = map[int]map[int][]string{
	0: {0: {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"}, 1: {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"}},
	1: {0: {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"}, 1: {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"}},
	2: {1: {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"}},
}

func composedMaxVectors(macro string) []map[string]string {
	group1 := maxComposed[1][digit(macro, 0)]
	group2 := maxComposed[2][digit(macro, 1)]
	group3 := eq3Composed[digit(macro, 2)][digit(macro, 5)]
	group4 := maxComposed[4][digit(macro, 3)]
	group5 := maxComposed[5][digit(macro, 4)]
	var vectors []map[string]string
	for _, a := range group1 {
		for _, b := range group2 {
			for _, c := range group3 {
				for _, d := range group4 {
					for _, e := range group5 {
						v := map[string]string{}
						for _, part := range []string{a, b, c, d, e} {
							for _, item := range strings.Split(strings.Trim(part, "/"), "/") {
								if key, value, ok := strings.Cut(item, ":"); ok {
									v[key] = value
								}
							}
						}
						vectors = append(vectors, v)
					}
				}
			}
		}
	}
	return vectors
}

func distances(vector, highest map[string]string) map[string]float64 {
	levels := map[string]map[string]float64{
		"AV": {"N": 0, "A": .1, "L": .2, "P": .3}, "PR": {"N": 0, "L": .1, "H": .2}, "UI": {"N": 0, "P": .1, "A": .2},
		"AC": {"L": 0, "H": .1}, "AT": {"N": 0, "P": .1},
		"VC": {"H": 0, "L": .1, "N": .2}, "VI": {"H": 0, "L": .1, "N": .2}, "VA": {"H": 0, "L": .1, "N": .2},
		"SC": {"H": .1, "L": .2, "N": .3}, "SI": {"S": 0, "H": .1, "L": .2, "N": .3}, "SA": {"S": 0, "H": .1, "L": .2, "N": .3},
		"CR": {"H": 0, "M": .1, "L": .2}, "IR": {"H": 0, "M": .1, "L": .2}, "AR": {"H": 0, "M": .1, "L": .2},
	}
	result := make(map[string]float64, len(levels))
	for key, values := range levels {
		actual := metric(vector, key)
		max := metric(highest, key)
		actualLevel, ok1 := values[actual]
		maxLevel, ok2 := values[max]
		if !ok1 || !ok2 || actualLevel < maxLevel {
			return nil
		}
		result[key] = actualLevel - maxLevel
	}
	return result
}

func lowerScore(lower, current float64) float64 {
	if math.IsNaN(lower) {
		return math.NaN()
	}
	return current - lower
}

func metricIndex(key string) int {
	for i, candidate := range metricOrder {
		if key == candidate {
			return i
		}
	}
	return -1
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func digit(macro string, index int) int {
	if index < 0 || index >= len(macro) {
		return 0
	}
	return int(macro[index] - '0')
}

func replaceDigit(macro string, index, value int) string {
	if index < 0 || index >= len(macro) || value < 0 || value > 9 {
		return macro
	}
	b := []byte(macro)
	b[index] = byte('0' + value)
	return string(b)
}
