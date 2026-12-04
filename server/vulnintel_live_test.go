package server

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestVulnIntelLiveSync 对真的三个源跑一轮同步。默认跳过：只有显式设了 ARTEX_VULNINTEL_LIVE 才跑，并且只连隔离库
// （newTestManager 里核过库名）。这是「引擎只对着假源跑过」那条没验到的项的实跑入口，同时量真实耗时
// （每页的取数 / 落库耗时由引擎的进度日志给出）。跑完数据留在隔离库里，供量检索耗时用；之后的用例都会先清表。
//
//	ARTEX_VULNINTEL_LIVE=<回看天数>   全量只取最近这些天（NVD 按 120 天一个窗口，给 120 的倍数最省请求）
//	ARTEX_VULNINTEL_LIVE=full         1999 年起的整个库（没有 NVD key 要二十分钟以上）
//	ARTEX_VULNINTEL_LIVE_PROXY        经这个代理出网（留空直连）
//	ARTEX_VULNINTEL_LIVE_KEY          NVD 的 key（可以不给）
//	ARTEX_VULNINTEL_LIVE_OUT          把汇总写成 JSON 到这个路径（可以不给）
//
// 跑法（在运维工作区根目录）：
//
//	ARTEX_VULNINTEL_LIVE=120 python -I -X utf8 scripts/artex-wf.py gotest --label vi-live -- ./server -run TestVulnIntelLiveSync -count=1 -timeout 60m -v
func TestVulnIntelLiveSync(t *testing.T) {
	span := os.Getenv("ARTEX_VULNINTEL_LIVE")
	if span == "" {
		t.Skip("默认不对真的源跑：设 ARTEX_VULNINTEL_LIVE=<回看天数|full> 才跑")
	}
	days := 0
	if span != "full" {
		n, err := strconv.Atoi(span)
		if err != nil || n <= 0 {
			t.Fatalf("ARTEX_VULNINTEL_LIVE=%q：要么是正整数（回看天数），要么是 full", span)
		}
		days = n
	}
	m := newTestManager(t, t.TempDir())
	if _, err := m.pg.Exec(`TRUNCATE vulnintel.cves, vulnintel.cve_products, vulnintel.epss, vulnintel.sync_state`); err != nil {
		t.Fatal(err)
	}
	feeds, err := newVulnintelFeeds(vulnintelFeedOptions{
		APIKey: os.Getenv("ARTEX_VULNINTEL_LIVE_KEY"),
		Proxy:  os.Getenv("ARTEX_VULNINTEL_LIVE_PROXY"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(feeds.client.CloseIdleConnections)
	feeds.onRetry = func(err error, wait time.Duration) { t.Logf("取数失败，%v 后重试：%v", wait, err) }
	origStart := vulnintelFullStart
	if days > 0 {
		vulnintelFullStart = time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).Truncate(24 * time.Hour)
	}
	t.Cleanup(func() { vulnintelFullStart = origStart })

	started := time.Now()
	sy := &vulnintelSyncer{pg: m.pg, feeds: feeds, now: time.Now, logf: t.Logf}
	err = sy.run(t.Context())
	elapsed := time.Since(started)

	st, _ := m.pg.GetSyncState(t.Context(), "nvd")
	counts, _ := m.pg.CVECounts(t.Context())
	summary := map[string]any{"span": span, "elapsed_sec": int(elapsed.Seconds()), "cves": counts.Total, "kev": counts.KEV,
		"epss_rows": counts.EPSSRows, "nvd_phase": "", "nvd_error": "", "error": ""}
	if st != nil {
		p := viProgress(t, st.Cursor)
		summary["nvd_phase"], summary["nvd_error"] = st.Phase, st.LastError
		summary["nvd_pages"], summary["nvd_records"], summary["nvd_inserted"] = p.Pages, p.Records, p.Inserted
	}
	if err != nil {
		summary["error"] = err.Error()
	}
	raw, _ := json.MarshalIndent(summary, "", "  ")
	t.Logf("LIVE SUMMARY: %s", raw)
	if out := os.Getenv("ARTEX_VULNINTEL_LIVE_OUT"); out != "" {
		if werr := os.WriteFile(out, raw, 0o600); werr != nil {
			t.Errorf("写结果文件：%v", werr)
		}
	}
	if err != nil {
		t.Fatalf("这一轮同步失败：%v", err)
	}
	if counts.Total == 0 || st == nil || st.Phase != "incremental" {
		t.Fatalf("同步之后库里应当有数据、NVD 应当进增量：counts=%+v state=%+v", counts, st)
	}
}
