package db

import (
	"errors"
	"fmt"
	"testing"
)

// report_finding / bind_finding_traffic / HTTP POST / hint 交接的唯一收口是
// NormalizeTrafficRefs：条数必须设上限，否则一次调用就能让服务端按引用各读一遍全文、
// 写一份快照。
func TestNormalizeTrafficRefsCapsCount(t *testing.T) {
	refs := func(n int) []TrafficRef {
		out := make([]TrafficRef, 0, n)
		for i := range n {
			out = append(out, TrafficRef{TrafficID: fmt.Sprintf("t-%03d", i)})
		}
		return out
	}
	if got, err := NormalizeTrafficRefs(refs(MaxTrafficRefsPerFinding)); err != nil || len(got) != MaxTrafficRefsPerFinding {
		t.Fatalf("上限内应原样通过：len=%d err=%v", len(got), err)
	}
	got, err := NormalizeTrafficRefs(refs(MaxTrafficRefsPerFinding + 1))
	if !errors.Is(err, ErrInputInvalid) || got != nil {
		t.Fatalf("超上限应作为内容不合法拒绝：got=%v err=%v", got, err)
	}
	// 重复的 ID 只算一条：去重后不超上限的不该被拒。
	dup := append(refs(MaxTrafficRefsPerFinding), TrafficRef{TrafficID: "t-000"})
	if got, err := NormalizeTrafficRefs(dup); err != nil || len(got) != MaxTrafficRefsPerFinding {
		t.Fatalf("去重后不超上限不该被拒：len=%d err=%v", len(got), err)
	}
}
