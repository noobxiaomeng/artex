package db

import (
	"strings"
	"testing"
)

// TestNormalizeScheduleInputComparesParsedClocks 盯的是「同日一次性计划用字符串比时间」这一格：
// time.Parse("15:04") 接受未补零的 "9:30"，字符串比较下 "9:30"→"10:00" 被误拒、
// "09:30"→"9:15" 反而放行。归一化后必须按时间比，且归一化结果要回写。
func TestNormalizeScheduleInputComparesParsedClocks(t *testing.T) {
	base := TaskScheduleInput{
		Name:         "same-day window",
		TimezoneMode: "beijing",
		ScheduleType: "once",
		RunDate:      "2030-01-01",
		EndDate:      "2030-01-01",
	}

	// 合法窗口（未补零的开始时间）：必须放行，且回写成 HH:MM。
	ok := base
	ok.StartTime = "9:30"
	ok.EndTime = "10:00"
	got, err := normalizeScheduleInput(ok)
	if err != nil {
		t.Fatalf("9:30 → 10:00 must be accepted, got %v", err)
	}
	if got.StartTime != "09:30" || got.EndTime != "10:00" {
		t.Fatalf("clocks not normalized: start=%q end=%q", got.StartTime, got.EndTime)
	}

	// 非法窗口（未补零的结束时间早于开始时间）：必须拒绝。
	bad := base
	bad.StartTime = "09:30"
	bad.EndTime = "9:15"
	if _, err := normalizeScheduleInput(bad); err == nil || !strings.Contains(err.Error(), "结束时间必须晚于开始时间") {
		t.Fatalf("09:30 → 9:15 must be rejected, got %v", err)
	}

	// 相等也必须拒绝（结束不晚于开始）。
	equal := base
	equal.StartTime = "9:30"
	equal.EndTime = "09:30"
	if _, err := normalizeScheduleInput(equal); err == nil {
		t.Fatal("9:30 → 09:30 must be rejected (end must be strictly later)")
	}
}
