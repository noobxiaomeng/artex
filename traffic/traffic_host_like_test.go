package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// seedHostRows 给每个 host 种两条索引行（DeleteHost 的删除面与文件树都由它们决定）。
func seedHostRows(t *testing.T, tr *Traffic, dir string, hosts ...string) {
	t.Helper()
	for i, h := range hosts {
		for j := 0; j < 2; j++ {
			id := fmt.Sprintf("%d-%04d", i+1, j+1)
			exDir := filepath.Join(dir, h, "GET", id)
			if err := os.MkdirAll(exDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(exDir, "meta.json"), []byte(fmt.Sprintf(`{"id":%q,"host":%q}`, id, h)), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
				id, i*10+j+1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func countHostRows(t *testing.T, tr *Traffic, host string) int {
	t.Helper()
	var c int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestDeleteHostTreatsLikeMetacharsLiterally：host 里的 `_` 是 LIKE 的单字符通配符——删 app_db.local
// 不该连带删掉 appXdb.local；`%` 也不该等于「清空全部」。筛选与删除同一口径（Page 的 host 过滤器同理）。
func TestDeleteHostTreatsLikeMetacharsLiterally(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seedHostRows(t, tr, dir, "app_db.local", "appXdb.local", "other.example")

	// Page 的 host 过滤器：筛选 app_db.local 只应看到它自己那两行。
	_, total, err := tr.Page(PageQuery{Host: "app_db.local"}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("筛选 app_db.local 应命中 2 行，实际 %d（_ 被当成了通配符）", total)
	}

	n, err := tr.DeleteHost("app_db.local")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("DeleteHost(app_db.local)=%d, want 2", n)
	}
	if c := countHostRows(t, tr, "appXdb.local"); c != 2 {
		t.Fatalf("appXdb.local 的行被连带删掉了：剩 %d 行", c)
	}
	if c := countHostRows(t, tr, "other.example"); c != 2 {
		t.Fatalf("other.example 的行被删掉了：剩 %d 行", c)
	}
	if _, err := os.Stat(filepath.Join(dir, "appXdb.local")); err != nil {
		t.Fatalf("appXdb.local 的文件树被删了：%v", err)
	}

	// `%` 按字面量匹配，不是「全部」。
	if n, err = tr.DeleteHost("%"); err != nil {
		t.Fatalf("DeleteHost(%%)=%d, err=%v", n, err)
	} else if n != 0 {
		t.Fatalf("DeleteHost(%%)=%d，want 0（%% 不该当通配符）", n)
	}
	if c := countHostRows(t, tr, "appXdb.local"); c != 2 {
		t.Fatalf("DeleteHost(%%) 清空了流量：appXdb.local 剩 %d 行", c)
	}
}

// TestPageHostFilterEscapesLikeMetachars：同一个 host 过滤器在列表页与删除上口径一致。
func TestPageHostFilterEscapesLikeMetachars(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seedHostRows(t, tr, dir, "app_db.local", "appXdb.local")

	rows, total, err := tr.Page(PageQuery{Host: "app_db.local"}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(rows) != 2 {
		t.Fatalf("筛选 app_db.local 应命中 2 行，实际 total=%d rows=%d", total, len(rows))
	}
	for _, r := range rows {
		if r.Host != "app_db.local" {
			t.Fatalf("筛选 app_db.local 混进了 %q", r.Host)
		}
	}
}
