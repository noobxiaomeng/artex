// cvss4check validates local reference data without loading ARTEX's database
// package or running Go tests. Run it from src with the two reference paths.
package main

import (
	"bufio"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/cvss4"
)

var scorePattern = regexp.MustCompile(`'score': ([^,}]+)`)
var vectorPattern = regexp.MustCompile(`'vector': '([^']*)'`)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: cvss4check <reference-vectors> <reference-scores>")
		os.Exit(2)
	}
	if err := check(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(vectorPath, scorePath string) error {
	if err := checkMetricGroups(); err != nil {
		return err
	}
	vectors, err := os.Open(vectorPath)
	if err != nil {
		return err
	}
	defer vectors.Close()
	scores, err := os.Open(scorePath)
	if err != nil {
		return err
	}
	defer scores.Close()
	vs, ss := bufio.NewScanner(vectors), bufio.NewScanner(scores)
	var rows, valid, invalid, failed int
	for vs.Scan() {
		rows++
		vector := vs.Text()
		if rows == 1 {
			vector = strings.TrimPrefix(vector, "\uFEFF")
		}
		if !ss.Scan() {
			return fmt.Errorf("reference scores ended at row %d: %v", rows, ss.Err())
		}
		row := ss.Text()
		got, parseErr := cvss4.ParseAndScore(vector)
		if row == "Invalid vector string" || strings.Contains(row, "'score': 'error'") {
			invalid++
			if parseErr == nil {
				failed++
				fmt.Printf("row %d: accepted invalid vector %q\n", rows, vector)
			}
			continue
		}
		match := scorePattern.FindStringSubmatch(row)
		refVector := vectorPattern.FindStringSubmatch(row)
		if len(match) != 2 || len(refVector) != 2 || refVector[1] != vector {
			return fmt.Errorf("malformed/misaligned reference at row %d", rows)
		}
		want, err := strconv.ParseFloat(strings.Trim(match[1], "'\" "), 64)
		if err != nil || math.IsNaN(want) || math.IsInf(want, 0) || want < 0 || want > 10 {
			return fmt.Errorf("invalid reference score at row %d: %q", rows, match[1])
		}
		valid++
		if parseErr != nil || got.Score != want || got.Vector != vector {
			failed++
			fmt.Printf("row %d: score=%.1f want=%.1f err=%v vector=%s\n", rows, got.Score, want, parseErr, vector)
		}
	}
	if err := vs.Err(); err != nil {
		return err
	}
	if ss.Scan() {
		return fmt.Errorf("extra reference score rows")
	}
	if err := ss.Err(); err != nil {
		return err
	}
	fmt.Printf("rows=%d valid=%d invalid=%d discrepancies=%d\n", rows, valid, invalid, failed)
	if failed != 0 || valid == 0 {
		return fmt.Errorf("reference validation failed")
	}
	return nil
}

// Reference files only contain numeric scores. Check the independent product
// contract for nomenclature, defaults, and supplemental/modified metrics too.
func checkMetricGroups() error {
	const base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N"
	baseline, err := cvss4.ParseAndScore(base)
	if err != nil {
		return err
	}
	cases := []struct {
		suffix       string
		nomenclature string
		sameScore    bool
	}{
		{suffix: "", nomenclature: "CVSS-B", sameScore: true},
		{suffix: "/E:X/CR:X/IR:X/AR:X/MAV:X", nomenclature: "CVSS-B", sameScore: true},
		{suffix: "/E:A", nomenclature: "CVSS-BT", sameScore: true},
		{suffix: "/CR:H", nomenclature: "CVSS-BE", sameScore: true},
		{suffix: "/E:A/CR:H", nomenclature: "CVSS-BTE", sameScore: true},
		{suffix: "/S:P/AU:Y/R:A/V:D/RE:H/U:Red", nomenclature: "CVSS-B", sameScore: true},
		{suffix: "/MVC:N/MVI:N/MVA:N", nomenclature: "CVSS-BE", sameScore: false},
	}
	for _, tc := range cases {
		result, err := cvss4.ParseAndScore(base + tc.suffix)
		if err != nil || result.Nomenclature != tc.nomenclature {
			return fmt.Errorf("metric group contract failed for %q: %+v, %v", tc.suffix, result, err)
		}
		want := 0.0
		if tc.sameScore {
			want = baseline.Score
		}
		if result.Score != want {
			return fmt.Errorf("default/modified/supplemental contract failed for %q", tc.suffix)
		}
	}
	fmt.Printf("metric_group_contracts=%d passed\n", len(cases))
	return nil
}
