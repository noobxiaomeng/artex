// Run from src with: GOPROXY=off GOSUMDB=off go run -mod=readonly ../scripts/verify_cvss4_chain.go
// This verifier never opens a database connection or starts an ARTEX server.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func require(ok bool, label string) {
	if !ok {
		panic(label)
	}
}

func main() {
	const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
	zero := 0.0
	ctx := context.Background()
	// Nil database handles make an accidental database access fail immediately.
	var database *db.DB
	_, err := database.SetFindingCVSS4(ctx, 1, "CVSS:4.0/AV:invalid")
	require(errors.Is(err, db.ErrInvalidCVSS4Vector), "PATCH invalid vector must fail before database access")
	_, err = db.RecordFindingTx(ctx, nil, db.RecordFindingInput{Severity: "high", CVSS4Vector: "invalid"}, nil)
	require(err != nil && strings.Contains(err.Error(), "CVSS"), "creation invalid vector must fail before transaction access")

	now := time.Date(2026, 11, 13, 0, 0, 0, 0, time.FixedZone("UTC+8", 8*60*60))
	for _, scored := range []bool{false, true} {
		finding := &db.DBFinding{ID: 1, Name: "Offline fixture", Severity: "high", CreatedAt: now}
		payload := map[string]any{"name": finding.Name, "severity": finding.Severity}
		if scored {
			finding.CVSS4Vector, finding.CVSS4Score, finding.CVSS4Nomenclature = vector, &zero, "CVSS-B"
			payload["cvss4_vector"], payload["cvss4_score"], payload["cvss4_nomenclature"] = vector, zero, "CVSS-B"
		}
		raw, err := json.Marshal(payload)
		require(err == nil, "payload serialization")
		renderers := map[string]string{
			"summary": report.FindingsMarkdown([]*db.DBFinding{finding}, now),
			"single":  report.SingleFindingMarkdown(finding, now),
			"src":     report.FindingsSrcSubmit([]*db.DBFinding{finding}, now),
			"task":    report.Markdown(report.Input{GeneratedAt: now, Findings: []*db.Node{{Payload: raw}}}),
		}
		for name, rendered := range renderers {
			if scored {
				require(strings.Contains(rendered, "0.0 / 10.0") && strings.Contains(rendered, vector) && strings.Contains(rendered, "CVSS-B"), name+" must preserve a zero score and its vector/nomenclature")
			} else {
				require(strings.Contains(rendered, "**CVSS 4.0 技术评分**：未评分"), name+" must label legacy findings as unscored")
			}
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(report.FindingsCSV([]*db.DBFinding{finding})), "\uFEFF"))).ReadAll()
		require(err == nil && len(rows) == 2 && len(rows[1]) == len(rows[0]), "CSV structure")
		if scored {
			require(rows[1][4] == "0.0" && rows[1][5] == vector && rows[1][6] == "CVSS-B", "CSV score/vector/nomenclature")
		} else {
			require(rows[1][4] == "未评分" && rows[1][5] == "" && rows[1][6] == "", "CSV legacy values")
		}
		finding.Report = "Previously generated assessment"
		finding.EvidenceVersion, finding.ReportEvidenceVersion = 2, 1
		require(strings.Contains(report.FindingsSrcSubmit([]*db.DBFinding{finding}, now), "以下详细报告待更新"), "SRC export must warn about stale reports after score changes or clearing")
		finding.ReportEvidenceVersion = finding.EvidenceVersion
		require(!strings.Contains(report.FindingsSrcSubmit([]*db.DBFinding{finding}, now), "以下详细报告待更新"), "current SRC report must not be labeled stale")
	}
	fmt.Println("PASS: invalid-vector rejection before DB access; zero and unscored values across four Markdown exports and CSV; stale SRC report warnings")
}
