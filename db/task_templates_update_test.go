package db

import (
	"fmt"
	"testing"
	"time"
)

// TestUpdateTaskTemplateCarriesCategoryAndRules 盯的是「全量入参只搬了一半字段」这一格：
// UpdateTaskTemplate 收 TaskTemplateInput，却把 CategoryID / InterceptRules 静默丢弃
// （CASE 分支保持旧值），与 CreateTaskTemplate 不一致。
func TestUpdateTaskTemplateCarriesCategoryAndRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() }) // 先登记 → 最后执行

	suffix := time.Now().UnixNano()
	category, err := d.CreateTaskCategory(fmt.Sprintf("b20 template cat %d", suffix))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCategory(category.ID) })

	name := fmt.Sprintf("b20-template-%d", suffix)
	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: name, Description: "desc", Goal: "goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskTemplate(created.ID) })
	if created.CategoryID != nil || len(created.InterceptRules) != 0 {
		t.Fatalf("unexpected create defaults: %+v", created)
	}

	rules := []TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example", Note: "n"},
		{Enabled: true, Action: "allow", Kind: "cidr", Pattern: "10.0.0.0/8", Note: "n2"},
	}
	updated, err := d.UpdateTaskTemplate(created.ID, TaskTemplateInput{
		Name: name, Description: "desc v2", Goal: "goal v2",
		CategoryID: &category.ID, InterceptRules: rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.CategoryID == nil || *updated.CategoryID != category.ID {
		t.Fatalf("category dropped by UpdateTaskTemplate: %+v", updated.CategoryID)
	}
	if len(updated.InterceptRules) != len(rules) {
		t.Fatalf("intercept rules dropped: got %d, want %d", len(updated.InterceptRules), len(rules))
	}
	if updated.InterceptRules[0].Pattern != rules[0].Pattern || updated.InterceptRules[1].Action != "allow" {
		t.Fatalf("intercept rules round-trip mismatch: %+v", updated.InterceptRules)
	}
	if updated.Description != "desc v2" || updated.Goal != "goal v2" {
		t.Fatalf("plain fields not updated: %+v", updated)
	}

	// 清空也要生效（全量语义）：把 category / rules 显式清掉。
	cleared, err := d.UpdateTaskTemplate(created.ID, TaskTemplateInput{
		Name: name, Description: "desc v3", Goal: "goal v3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.CategoryID != nil || len(cleared.InterceptRules) != 0 {
		t.Fatalf("explicit clear did not take effect: %+v", cleared)
	}
}
