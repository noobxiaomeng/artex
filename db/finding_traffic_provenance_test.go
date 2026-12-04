package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// RecordFinding 落库必须把 provenance 三列（llm_profile/task_mode/src_rules_sha）
// 按 RecordFindingInput 入参写入；空入参写空串、不报错——metrics by_model/by_mode
// 的 HAVING <> '' 会跳过空维度（宁空勿错），这里锁住"按入参原样落库"的契约。
func TestRecordFindingProvenanceColumns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	rules := "测试收录规则：收录低危，越权类优先"
	sum := sha256.Sum256([]byte(rules))
	rulesSHA := hex.EncodeToString(sum[:])

	cases := []struct {
		name       string
		input      RecordFindingInput
		wantProf   string
		wantMode   string
		wantSHA    string
	}{
		{
			name:     "三列非空按入参写入",
			input:    RecordFindingInput{Summary: "provenance filled", Severity: "low", LLMProfile: "me1", TaskMode: "src", SrcRulesSHA: rulesSHA},
			wantProf: "me1",
			wantMode: "src",
			wantSHA:  rulesSHA,
		},
		{
			name:     "空入参写空串不报错",
			input:    RecordFindingInput{Summary: "provenance empty", Severity: "low"},
			wantProf: "",
			wantMode: "",
			wantSHA:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTask("provenance "+tc.name, "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			in := tc.input
			in.TaskID = task.ID
			in.ExplorationID = task.ExplorationID
			f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			var gotProf, gotMode, gotSHA string
			if err = d.QueryRow(
				`SELECT COALESCE(llm_profile,''), COALESCE(task_mode,''), COALESCE(src_rules_sha,'') FROM findings WHERE id=$1`,
				f.FindingID,
			).Scan(&gotProf, &gotMode, &gotSHA); err != nil {
				t.Fatal(err)
			}
			if gotProf != tc.wantProf || gotMode != tc.wantMode || gotSHA != tc.wantSHA {
				t.Fatalf("provenance = (%q, %q, %q), want (%q, %q, %q)",
					gotProf, gotMode, gotSHA, tc.wantProf, tc.wantMode, tc.wantSHA)
			}
		})
	}
}
