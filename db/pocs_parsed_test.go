package db

import (
	"errors"
	"testing"

	"github.com/Autumn-27/artex/poc"
)

// TestUpsertParsed：界面导入与运维工具 scripts/poc-import 共用的入库那一段——条目没写来源的按解析格式记；
// 新插入与更新分开计；单条失败（不合法的条目）不中断这一份的其余条目，计一笔失败并带回第一个错误。
func TestUpsertParsed(t *testing.T) {
	d := pocTestDB(t)
	ctx := t.Context()
	res := poc.ParseResult{Format: "nuclei", Inputs: []poc.Input{
		{Key: "ops-upsert-parsed-1", Name: "first", Content: "id: first"},
		{Key: "ops-upsert-parsed-bad", Name: "bad", Category: "nope"},
		{Key: "ops-upsert-parsed-2", Name: "second", Source: "manual", Content: "id: second"},
	}}
	inserted, updated, failed, firstErr := d.UpsertParsed(ctx, res)
	if inserted != 2 || updated != 0 || failed != 1 || !errors.Is(firstErr, poc.ErrInvalid) {
		t.Fatalf("第一遍：inserted=%d updated=%d failed=%d firstErr=%v", inserted, updated, failed, firstErr)
	}
	var source string
	if err := d.QueryRow(`SELECT source FROM pocs WHERE key=$1`, "ops-upsert-parsed-1").Scan(&source); err != nil || source != "nuclei" {
		t.Fatalf("没写来源的条目应按解析格式记：source=%q err=%v", source, err)
	}

	// 同一份再来一遍：按身份更新，条目数不变。
	inserted, updated, failed, _ = d.UpsertParsed(ctx, res)
	if inserted != 0 || updated != 2 || failed != 1 {
		t.Fatalf("第二遍：inserted=%d updated=%d failed=%d", inserted, updated, failed)
	}
}
