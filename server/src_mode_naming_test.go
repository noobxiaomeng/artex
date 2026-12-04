package server

import (
	"strings"
	"testing"
)

// TestSrcDisciplineCallsItTier：模型侧的纪律段与界面同一个口径——选档位的地方叫「档位」，档位的名字是
// 「SRC」，不带「模式」二字（老大 2026-12-02 定的叫法；界面那侧由 web 的源码钉子用例守着）。
func TestSrcDisciplineCallsItTier(t *testing.T) {
	if !strings.Contains(srcModeDiscipline, "【SRC 档纪律") || strings.Contains(srcModeDiscipline, "模式") {
		t.Fatalf("SRC 纪律段的标题应叫「SRC 档纪律」、正文不出现「模式」：%s", srcModeDiscipline)
	}
}
