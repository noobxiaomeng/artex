package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestTaskDTOFindingsOnlyWhereCalculated：按严重度分档的漏洞数只有任务列表接口算（一次批量查询）；详情 / 新建 /
// 分类 / 元数据这些接口回的是同一个 TaskDTO，没算就不该回一个全是 0 的 findings——读接口的人会以为任务真没有漏洞。
func TestTaskDTOFindingsOnlyWhereCalculated(t *testing.T) {
	raw, err := json.Marshal(taskDTO(&Task{ID: "7"}, "created"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"findings"`) {
		t.Fatalf("没算过的漏洞数不该出现在回包里：%s", raw)
	}
	listed, err := json.Marshal(TaskDTO{Findings: &FindingCountsDTO{Critical: 1, Low: 2}})
	if err != nil || !strings.Contains(string(listed), `"findings":{"critical":1,"high":0,"medium":0,"low":2}`) {
		t.Fatalf("列表接口算出来的漏洞数照常回：%s %v", listed, err)
	}
}
