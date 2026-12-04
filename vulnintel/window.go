package vulnintel

import "time"

// Window 是一次 NVD 查询的时间窗 [Start, End)。NVD 要求 pubStartDate / pubEndDate 之间不超过 120 天，
// 所以一次全量要切成首尾相接的几个窗口。
type Window struct {
	Start time.Time
	End   time.Time
}

// NVDMaxWindow 是 NVD 允许的单次查询跨度上限。
const NVDMaxWindow = 120 * 24 * time.Hour

// Windows 把 [start, end) 切成跨度不超过 NVDMaxWindow 的窗口，首尾相接（上一窗的 End 是下一窗的 Start），
// 最后一窗以 end 结尾。空区间、或 end 不晚于 start，给空的切片（不是 nil）。
func Windows(start, end time.Time) []Window {
	windows := []Window{}
	if !end.After(start) {
		return windows
	}
	for cur := start; cur.Before(end); {
		stop := cur.Add(NVDMaxWindow)
		if stop.After(end) {
			stop = end
		}
		windows = append(windows, Window{Start: cur, End: stop})
		cur = stop
	}
	return windows
}

// NVDTimeParam 是 NVD 查询参数里的时间写法：UTC、精确到毫秒（时区后缀 +00:00 由取数器拼，它要 URL 编码）。
func NVDTimeParam(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000")
}
