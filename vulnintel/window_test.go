package vulnintel

import (
	"reflect"
	"testing"
	"time"
)

func TestWindowsSplitsLongRange(t *testing.T) {
	start := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 180)
	got := Windows(start, end)
	if len(got) != 2 {
		t.Fatalf("180 天应当切成 2 个窗口，得到 %d 个", len(got))
	}
	if !got[0].Start.Equal(start) || !got[0].End.Equal(start.Add(NVDMaxWindow)) {
		t.Fatalf("第一个窗口 = %s ~ %s", got[0].Start, got[0].End)
	}
	if !got[1].Start.Equal(got[0].End) || !got[1].End.Equal(end) {
		t.Fatalf("第二个窗口应当首尾相接、以 end 结尾，得到 %s ~ %s", got[1].Start, got[1].End)
	}
	for _, w := range got {
		if span := w.End.Sub(w.Start); span > NVDMaxWindow {
			t.Fatalf("窗口 %s ~ %s 跨度 %s 超过上限 %s", w.Start, w.End, span, NVDMaxWindow)
		}
	}
}

func TestWindowsExactAndEmpty(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := Windows(start, start.Add(NVDMaxWindow)); len(got) != 1 {
		t.Fatalf("恰好一个上限长度应当是 1 个窗口，得到 %d 个", len(got))
	}
	if got := Windows(start, start); len(got) != 0 {
		t.Fatalf("空区间不应当有窗口，得到 %d 个", len(got))
	}
	if got := Windows(start.Add(time.Hour), start); len(got) != 0 {
		t.Fatalf("结束早于开始不应当有窗口，得到 %d 个", len(got))
	}
	if reflect.TypeOf(Windows(start, start)).Kind() != reflect.Slice || Windows(start, start) == nil {
		t.Fatal("没有窗口时应当返回空的切片而不是 nil")
	}
}

func TestNVDQueryParamFormatsTime(t *testing.T) {
	at := time.Date(2026, 11, 25, 12, 30, 0, 123000000, time.UTC)
	if got := NVDTimeParam(at); got != "2026-11-25T12:30:00.123" {
		t.Fatalf("NVDTimeParam = %q", got)
	}
	// 非 UTC 的时间先化成 UTC 再格式化。
	local := time.Date(2026, 11, 26, 8, 0, 0, 0, time.FixedZone("CST", 8*3600))
	if got := NVDTimeParam(local); got != "2026-11-26T00:00:00.000" {
		t.Fatalf("非 UTC 的时间应当先化成 UTC，得到 %q", got)
	}
}
