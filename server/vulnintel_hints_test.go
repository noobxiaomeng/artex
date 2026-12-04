package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件钉住「同步一轮之后给任务提醒」的三段：通知（NotifyVulnIntel）、提醒怎么挑怎么写（hintVulnIntel）、
// 同步一轮真的会走到提醒（取数器收集该提醒的 CVE、Server 层一轮之后的接线）。

func bareNotifyTask() *Task { return &Task{notify: make(chan struct{}, 1)} }

// NotifyVulnIntel 把提醒排进触发列表；wake=false 只排队（还有意图在跑，下一轮本来就会来）；空正文不排。
func TestNotifyVulnIntel(t *testing.T) {
	detail := "离线漏洞库刚同步进来 2 条与本任务资产上的产品相关的 CVE（tomcat）。"
	t.Run("wake 时排队并唤醒规划者", func(t *testing.T) {
		task := bareNotifyTask()
		task.NotifyVulnIntel(detail, true)
		if evs := task.drainTriggers(); len(evs) != 1 || evs[0].Kind != agent.TriggerVulnIntel || evs[0].Detail != detail {
			t.Fatalf("应排进一条漏洞情报提醒：%+v", evs)
		}
		if !woke(task) {
			t.Fatal("wake=true 应唤醒规划者")
		}
	})
	t.Run("不 wake 时只排队", func(t *testing.T) {
		task := bareNotifyTask()
		task.NotifyVulnIntel(detail, false)
		if evs := task.drainTriggers(); len(evs) != 1 || evs[0].Kind != agent.TriggerVulnIntel || evs[0].Detail != detail {
			t.Fatalf("提醒应排给下一轮：%+v", evs)
		}
		if woke(task) {
			t.Fatal("wake=false 不该额外唤醒规划者")
		}
	})
	t.Run("空正文不排", func(t *testing.T) {
		task := bareNotifyTask()
		task.NotifyVulnIntel("  \n ", true)
		if evs := task.drainTriggers(); len(evs) != 0 || woke(task) {
			t.Fatalf("空正文不该排提醒、不该唤醒：%+v", evs)
		}
	})
	t.Run("正文里的首尾空白去掉", func(t *testing.T) {
		task := bareNotifyTask()
		task.NotifyVulnIntel("\n"+detail+"\n", false)
		if evs := task.drainTriggers(); len(evs) != 1 || evs[0].Detail != detail {
			t.Fatalf("排进去的应是去掉首尾空白的正文：%+v", evs)
		}
	})
}

// hintPlain 是那批「CVSS 9.5、不在野利用、没有描述」的 tomcat CVE 的编号：CVE-2099-9103 … 9130，共 28 条
// （描述为空，一行很短：一条提醒放得下上限 20 条）。
func hintPlain() []string {
	ids := []string{}
	for i := 9103; i <= 9130; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2099-%d", i))
	}
	return ids
}

// hintStruts 是那 20 条「CVSS 9.8、描述很长」的 struts CVE 的编号：CVE-2099-9180 … 9199（一行很长，一条提醒
// 放不下 20 条，按正文上限整行地砍）。
func hintStruts() []string {
	ids := []string{}
	for i := 9180; i <= 9199; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2099-%d", i))
	}
	return ids
}

// hintBaseIDs 是每个用例开头就在离线漏洞库里的 CVE（编号用 2099 年段的 91xx / 92xx，清库按前缀删）：
// 9101 / 9102 在野利用的 tomcat（9102 的分更高，排前面）；9103–9130 CVSS 9.5 的 tomcat；9131 nginx 9.0；
// 9132 nginx 6.0（不到阈值）；9133 redis 10.0；9134 没分、在野利用、产品写作「apache tomcat」；9180–9199 struts。
func hintBaseIDs() []string {
	return append([]string{"CVE-2099-9101", "CVE-2099-9102", "CVE-2099-9131", "CVE-2099-9132", "CVE-2099-9133",
		"CVE-2099-9134"}, append(hintPlain(), hintStruts()...)...)
}

// hintRecord 是一条离线漏洞库里的 CVE：一个产品、不限版本。
func hintRecord(id string, score float64, kevAdded, product, summary string) vulnintel.Record {
	day := time.Date(2024, 5, 1, 0, 0, 0, 0, time.UTC)
	return vulnintel.Record{
		ID: id, Published: day, LastModified: day, Status: "Analyzed", Summary: summary,
		CVSS31Score: score, CVSS31Severity: "HIGH", KEVAdded: kevAdded,
		Constraints: []vulnintel.Constraint{{Source: "nvd", VendorKey: "vendor", ProductKey: product,
			CPEURI: "cpe:2.3:a:vendor:" + product, Rules: []vulnintel.Rule{{Affected: true, Op: "any"}}}},
	}
}

// hintFixture 是一个只连库的 Manager、一个引擎，离线漏洞库里已有 hintBaseIDs；两个提醒设置从「没设过」开始。
type hintFixture struct {
	t *testing.T
	m *Manager
	e *Engine
}

func newHintFixture(t *testing.T) *hintFixture {
	t.Helper()
	m := profileContextTestManager(t)
	snap := captureSettings(t, m.pg, db.SettingVulnIntelHintsEnabled, db.SettingVulnIntelHintMinCVSS)
	t.Cleanup(func() {
		snap.restore(t)
		// cve_products / epss 对 cves 没有外键，逐张表删；task_hints 随任务级联。
		for _, sql := range []string{
			`DELETE FROM vulnintel.cve_products WHERE cve_id LIKE 'CVE-2099-91%' OR cve_id LIKE 'CVE-2099-92%'`,
			`DELETE FROM vulnintel.epss WHERE cve_id LIKE 'CVE-2099-91%' OR cve_id LIKE 'CVE-2099-92%'`,
			`DELETE FROM vulnintel.cves WHERE id LIKE 'CVE-2099-91%' OR id LIKE 'CVE-2099-92%'`,
		} {
			if _, err := m.pg.Exec(sql); err != nil {
				t.Errorf("清理测试用的 CVE（%s）: %v", sql, err)
			}
		}
	})
	recs := []vulnintel.Record{
		hintRecord("CVE-2099-9101", 9.8, "2024-01-05", "tomcat", "Tomcat AJP 文件读取"),
		hintRecord("CVE-2099-9102", 10, "2024-01-03", "tomcat", "Tomcat 远程代码执行"),
		hintRecord("CVE-2099-9131", 9.0, "", "nginx", "NGINX request smuggling"),
		hintRecord("CVE-2099-9132", 6.0, "", "nginx", "NGINX 信息泄露"),
		hintRecord("CVE-2099-9133", 10, "", "redis", "Redis Lua sandbox escape"),
		hintRecord("CVE-2099-9134", 0, "2024-02-01", "apache tomcat", "Tomcat 样例目录里的脚本 RCE"),
	}
	for _, id := range hintPlain() {
		recs = append(recs, hintRecord(id, 9.5, "", "tomcat", ""))
	}
	for _, id := range hintStruts() {
		recs = append(recs, hintRecord(id, 9.8, "", "struts", strings.Repeat("远程命令执行；", 40)+id))
	}
	f := &hintFixture{t: t, m: m, e: NewEngine(m)}
	f.insert(recs...)
	return f
}

func (f *hintFixture) insert(recs ...vulnintel.Record) {
	f.t.Helper()
	if _, err := f.m.pg.UpsertCVEs(f.t.Context(), recs); err != nil {
		f.t.Fatalf("写入测试用的 CVE: %v", err)
	}
}

// task 建一个任务，名下登记一个带这些指纹的资产（地址不重复，免得并进别的用例的资产）。
func (f *hintFixture) task(techs ...string) *Task {
	f.t.Helper()
	task := newProfileContextTask(f.t, f.m, f.e, "general", "standard")
	url := fmt.Sprintf("https://hint-%s.example.com/", task.ID)
	if _, err := f.m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: url, Technologies: techs, TaskID: mustParseTaskID(f.t, task.ID),
	}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM assets WHERE url = $1`, url) })
	return task
}

// hinted 数这个任务已经被提醒过几条 CVE。
func (f *hintFixture) hinted(task *Task) int {
	f.t.Helper()
	var n int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM vulnintel.task_hints WHERE task_id = $1`, mustParseTaskID(f.t, task.ID)).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// 资产指纹对得上产品的任务各收到一条提醒并立刻唤醒：按先看哪个排、正文封顶、其余的只报个数；
// 对不上的不提醒；同一条 CVE 一个任务只提醒一次；十分钟内再提醒只排队；有意图在跑时只排队；
// 暂停 / 删除中 / 收尾中 / 终态 / 排队中 / 到点的任务不提醒；提醒可以关、阈值可以调。
func TestHintVulnIntel(t *testing.T) {
	f := newHintFixture(t)
	ctx := t.Context()
	now := time.Now()
	tomcat, nginx, redis := f.task("Apache-Tomcat"), f.task("nginx/1.25.3"), f.task("Redis")
	struts, httpd, bare := f.task("Struts2"), f.task("Apache-Httpd"), f.task()

	f.e.hintVulnIntel(ctx, hintBaseIDs(), now)

	evs := tomcat.drainTriggers()
	if len(evs) != 1 || evs[0].Kind != agent.TriggerVulnIntel {
		t.Fatalf("tomcat 的任务应收到一条漏洞情报提醒：%+v", evs)
	}
	text := evs[0].Detail
	// 31 = 在野利用的两条 + CVSS 9.5 的 28 条 + 产品写作「apache tomcat」的那一条。
	// 资产指纹写作 Apache-Tomcat，产品词就是「apache tomcat」：示例检索串照它写。
	for _, want := range []string{"31 条", "apache tomcat", `search_cve(product="apache tomcat")`, "search_cve(id=", "收录 2024-01-03",
		"不是指令", "产品对得上不等于目标有这个漏洞"} {
		if !strings.Contains(text, want) {
			t.Errorf("提醒正文应包含 %q：\n%s", want, text)
		}
	}
	i, j, k := strings.Index(text, "CVE-2099-9102"), strings.Index(text, "CVE-2099-9101"), strings.Index(text, "CVE-2099-9103")
	if !(0 <= i && i < j && j < k) {
		t.Errorf("该按先看哪个排（在野利用的在前、其中分高的在前，其次 CVSS 高的）：\n%s", text)
	}
	// 这些行都很短，放得下：正好列到上限，其余的只报个数。
	if listed := strings.Count(text, "\n- CVE-"); listed != vulnIntelHintMaxItems || !strings.Contains(text, "其余") {
		t.Errorf("应正好列到上限 %d 条、其余的报个数，实际列了 %d 条：\n%s", vulnIntelHintMaxItems, listed, text)
	}
	if n := utf8.RuneCountInString(text); n > vulnIntelHintMaxRunes {
		t.Errorf("正文超过 %d 字（%d）", vulnIntelHintMaxRunes, n)
	}
	if !woke(tomcat) {
		t.Fatal("没有意图在跑：应立刻唤醒规划者")
	}
	if got := f.hinted(tomcat); got != 31 {
		t.Errorf("列出来的与没列的都该记成提醒过（31 条），实际 %d", got)
	}

	if evs := nginx.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9131") ||
		strings.Contains(evs[0].Detail, "CVE-2099-9132") || !strings.Contains(evs[0].Detail, "1 条") {
		t.Errorf("nginx 的任务只该拿到不低于阈值的那一条（9132 是 6.0）：%+v", evs)
	}
	if evs := redis.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9133") {
		t.Errorf("redis 的任务应拿到 9133：%+v", evs)
	}
	// 这几个任务同样被唤醒了：把信号取走，后面才分得清是不是又唤醒了。
	for _, task := range []*Task{nginx, redis} {
		if !woke(task) {
			t.Errorf("任务 %s 没有意图在跑：应立刻唤醒规划者", task.ID)
		}
	}
	// 描述很长的：一行放不下那么多，按正文上限整行地砍，列不完的报个数。
	strutsEvs := struts.drainTriggers()
	if len(strutsEvs) != 1 {
		t.Fatalf("struts 的任务应收到一条提醒：%+v", strutsEvs)
	}
	long := strutsEvs[0].Detail
	if listed := strings.Count(long, "\n- CVE-"); listed < 1 || listed >= len(hintStruts()) || !strings.Contains(long, "其余") ||
		!strings.Contains(long, "20 条") {
		t.Errorf("20 条描述很长的该砍到上限以内、留「其余」，实际列了 %d 条：\n%s", listed, long)
	}
	if n := utf8.RuneCountInString(long); n > vulnIntelHintMaxRunes {
		t.Errorf("砍过之后正文应不超过 %d 字（%d）", vulnIntelHintMaxRunes, n)
	}
	for _, line := range strings.Split(long, "\n") {
		if strings.HasPrefix(line, "- CVE-") && utf8.RuneCountInString(line) > 150 {
			t.Errorf("每条的描述该截短，这一行太长了（%d 字）：%s", utf8.RuneCountInString(line), line)
		}
	}
	if !woke(struts) {
		t.Error("struts 的任务没有意图在跑：应立刻唤醒规划者")
	}
	// 初筛只是「词元有交集」：Apache-Httpd 与「apache tomcat」都有 apache 这个词元，但不是同一个产品。
	if evs := httpd.drainTriggers(); len(evs) != 0 || woke(httpd) {
		t.Errorf("只有词元交集、不是同一个产品的不该提醒：%+v", evs)
	}
	if evs := bare.drainTriggers(); len(evs) != 0 || woke(bare) {
		t.Errorf("名下没有带指纹的资产：不提醒、不唤醒：%+v", evs)
	}

	// 同一条 CVE 一个任务只提醒一次。
	f.e.hintVulnIntel(ctx, hintBaseIDs(), now.Add(time.Minute))
	for _, task := range []*Task{tomcat, nginx, redis, struts} {
		if evs := task.drainTriggers(); len(evs) != 0 || woke(task) {
			t.Fatalf("提醒过的 CVE 不该再提醒（任务 %s）：%+v", task.ID, evs)
		}
	}

	// 十分钟内再提醒：排给下一轮，不多买一轮规划；过了间隔才唤醒。
	f.insert(hintRecord("CVE-2099-9140", 9.9, "", "tomcat", "Tomcat 新来的高分"))
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9140"}, now.Add(5*time.Minute))
	if evs := tomcat.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9140") {
		t.Fatalf("新同步进来的 CVE 该提醒：%+v", evs)
	}
	if woke(tomcat) {
		t.Fatal("十分钟内再次提醒只排队，不该再唤醒")
	}
	f.insert(hintRecord("CVE-2099-9141", 9.9, "", "tomcat", "Tomcat 又一条"))
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9141"}, now.Add(vulnIntelHintPacing))
	if evs := tomcat.drainTriggers(); len(evs) != 1 || !woke(tomcat) {
		t.Fatalf("过了间隔该唤醒规划者：%+v", evs)
	}

	// 有意图在跑：下一轮本来就会来，提醒只排队。
	if _, err := nginx.Store.AddIntent(map[string]any{"summary": "继续测绘"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	f.insert(hintRecord("CVE-2099-9142", 9.5, "", "nginx", "NGINX 新来的"))
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9142"}, now.Add(2*vulnIntelHintPacing))
	if evs := nginx.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9142") {
		t.Fatalf("有意图在跑时提醒照样排队：%+v", evs)
	}
	if woke(nginx) {
		t.Fatal("有意图在跑时不该额外唤醒规划者")
	}

	// 不该提醒的任务：暂停（引擎的标记、任务上的标记）、删除中、收尾中、终态、排队中、到点。
	redisCVE := func(n int) []string {
		id := fmt.Sprintf("CVE-2099-%d", n)
		f.insert(hintRecord(id, 10, "", "redis", "Redis 新来的"))
		return []string{id}
	}
	setStatus := func(status string) {
		redis.updateLifecycle(func(s *taskLifecycleState) { s.Status = status })
	}
	guards := []struct {
		name       string
		set, unset func()
	}{
		{"用户暂停（引擎的标记）", func() { f.e.paused.Store(redis.ID, true) }, func() { f.e.paused.Delete(redis.ID) }},
		{"用户暂停（任务上的标记）",
			func() { redis.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true }) },
			func() { redis.updateLifecycle(func(s *taskLifecycleState) { s.Paused = false }) }},
		{"删除中", func() { f.e.deleting.Store(redis.ID, true) }, func() { f.e.deleting.Delete(redis.ID) }},
		{"收尾中", func() { f.e.settling.Store(redis.ID, true) }, func() { f.e.settling.Delete(redis.ID) }},
		{"已结束", func() { setStatus("done") }, func() { setStatus("running") }},
		{"排队中还没开跑",
			func() { redis.updateLifecycle(func(s *taskLifecycleState) { s.Queued = true }) },
			func() { redis.updateLifecycle(func(s *taskLifecycleState) { s.Queued = false }) }},
		{"已到点",
			func() { f.e.deadline.Store(redis.ID, now.Unix()) },
			func() { f.e.deadline.Delete(redis.ID) }},
	}
	guardAt := now.Add(3 * vulnIntelHintPacing)
	for i, g := range guards {
		g.set()
		f.e.hintVulnIntel(ctx, redisCVE(9150+i), guardAt)
		if evs := redis.drainTriggers(); len(evs) != 0 || woke(redis) {
			t.Errorf("「%s」的任务不该收到提醒：%+v", g.name, evs)
		}
		g.unset()
	}
	// 暂停期间没提醒出去的那条，恢复之后补得上（没被记成提醒过）。
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9150"}, guardAt.Add(vulnIntelHintPacing))
	if evs := redis.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9150") || !woke(redis) {
		t.Fatalf("恢复之后 9150 该提醒并唤醒：%+v", evs)
	}

	// 提醒关掉就不提醒；阈值可以调低，写坏了按缺省。
	if err := f.m.pg.SetBool(db.SettingVulnIntelHintsEnabled, false); err != nil {
		t.Fatal(err)
	}
	f.e.hintVulnIntel(ctx, redisCVE(9160), guardAt.Add(2*vulnIntelHintPacing))
	if evs := redis.drainTriggers(); len(evs) != 0 || woke(redis) {
		t.Errorf("提醒关掉时不该提醒：%+v", evs)
	}
	if err := f.m.pg.SetBool(db.SettingVulnIntelHintsEnabled, true); err != nil {
		t.Fatal(err)
	}
	if err := f.m.pg.SetSetting(db.SettingVulnIntelHintMinCVSS, "5.0"); err != nil {
		t.Fatal(err)
	}
	// 6.0 分的 9132 之前不到阈值，阈值调到 5.0 就到了。
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9132"}, guardAt.Add(2*vulnIntelHintPacing))
	if evs := nginx.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9132") {
		t.Errorf("阈值调到 5.0 之后，6.0 分的 9132 该提醒：%+v", evs)
	}
	// 阈值写坏了按缺省 9.0：5.5 分的不提醒，10 分的照样提醒。
	if err := f.m.pg.SetSetting(db.SettingVulnIntelHintMinCVSS, "abc"); err != nil {
		t.Fatal(err)
	}
	f.insert(hintRecord("CVE-2099-9170", 5.5, "", "nginx", "NGINX 低分的"))
	f.e.hintVulnIntel(ctx, []string{"CVE-2099-9170"}, guardAt.Add(3*vulnIntelHintPacing))
	if evs := nginx.drainTriggers(); len(evs) != 0 {
		t.Errorf("阈值写坏了按缺省 9.0，5.5 分的不该提醒：%+v", evs)
	}
	f.e.hintVulnIntel(ctx, redisCVE(9161), guardAt.Add(3*vulnIntelHintPacing))
	if evs := redis.drainTriggers(); len(evs) != 1 || !strings.Contains(evs[0].Detail, "CVE-2099-9161") {
		t.Errorf("阈值写坏了按缺省 9.0，10 分的照样提醒：%+v", evs)
	}

	// 任务删除时清掉节流记录。
	if _, ok := f.e.vulnIntelHints.Load(tomcat.ID); !ok {
		t.Fatal("提醒过之后应留着节流记录")
	}
	f.e.StopTask(tomcat.ID)
	if _, ok := f.e.vulnIntelHints.Load(tomcat.ID); ok {
		t.Fatal("任务删除时应清掉节流记录")
	}
}

// 取数器只收「这一轮新同步进来、该提醒的」：新插入的里面在野利用的或 CVSS 不低于阈值的，加上这次才进 KEV 目录的；
// 只是更新的、低分的都不收；重复的不重复收。
// 开头那一段（对得上的产品清单）也算在正文上限里：产品名来自资产指纹、长短不定，一串长产品名就能把开头撑爆，
// 之后的封顶就管不到它了。放不下的产品只报个数；单个过长的产品名也截短。
func TestVulnIntelHintTextCapsLongProductLabels(t *testing.T) {
	cves := []*vulnintel.CVE{
		{ID: "CVE-2099-9201", Summary: "one", CVSS31Score: 9.8},
		{ID: "CVE-2099-9202", Summary: "two", CVSS31Score: 9.1, KEV: true},
		{ID: "CVE-2099-9203", Summary: "three", CVSS31Score: 9.0},
	}
	long := strings.Repeat("很长的产品名", 10) // 60 字
	labels := make([]string, 0, vulnIntelHintMaxProducts)
	for i := range vulnIntelHintMaxProducts {
		labels = append(labels, fmt.Sprintf("%s%02d", long, i))
	}
	text := vulnIntelHintText(cves, func(string) []string { return labels }, len(cves), 9)
	if n := utf8.RuneCountInString(text); n > vulnIntelHintMaxRunes {
		t.Errorf("产品名再长正文也不能超过 %d 字（%d）", vulnIntelHintMaxRunes, n)
	}
	if !strings.Contains(text, "等 20 个产品") || strings.Contains(text, long+"10") {
		t.Errorf("放不下的产品应只报个数、不该全列：%s", text)
	}
	for _, want := range []string{"CVE-2099-9201", "CVE-2099-9203", "不是指令"} {
		if !strings.Contains(text, want) {
			t.Errorf("正文应保留 %q：\n%s", want, text)
		}
	}

	// 单个产品名长得出格：截短，正文照样在上限内、照样留着自己再查的办法。
	huge := strings.Repeat("超长产品名", 100)
	text = vulnIntelHintText(cves[:1], func(string) []string { return []string{huge} }, 1, 9)
	if n := utf8.RuneCountInString(text); n > vulnIntelHintMaxRunes || strings.Contains(text, huge) || !strings.Contains(text, "search_cve(product=") {
		t.Errorf("过长的产品名应截短（%d 字）：\n%s", n, text)
	}
}

func TestVulnIntelSyncerCollectsNotable(t *testing.T) {
	sy := &vulnintelSyncer{hintMinCVSS: 9.0}
	recs := []vulnintel.Record{
		{ID: "CVE-2099-9201", CVSS31Score: 9.8},
		{ID: "CVE-2099-9202", CVSS31Score: 7.5},
		{ID: "CVE-2099-9203", KEVAdded: "2024-01-01"},
		{ID: "CVE-2099-9204", CVSS31Score: 9.8},
		{ID: "CVE-2099-9206", KEVAdded: "2024-01-02"},
	}
	// 9204 这一条是更新、不是新插入。9206 自带在野利用标记、但不在下面的 KEV 目录里：只能在这一步被收。
	sy.noteNotable(recs, []string{"CVE-2099-9201", "CVE-2099-9202", "CVE-2099-9203", "CVE-2099-9206"})
	sy.noteNotable(recs[:1], []string{"CVE-2099-9201"})
	sy.noteNewlyKEV([]string{"CVE-2099-9203", "CVE-2099-9205"})
	if want := []string{"CVE-2099-9201", "CVE-2099-9203", "CVE-2099-9206", "CVE-2099-9205"}; !slices.Equal(sy.notable, want) {
		t.Fatalf("该收的：\n got %q\nwant %q", sy.notable, want)
	}
}

// nvdExtra 是假 NVD 条目里 descriptions 之后的那一段：CVSS v3.1 的分、受影响产品（affected 写法）、可选的 CISA 收录日期。
func nvdExtra(score float64, product, kevAdded string) string {
	s := fmt.Sprintf(`,"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1",`+
		`"vectorString":"AV:N/AC:L/Au:N/C:C/I:C/A:C","baseScore":%g,"baseSeverity":"CRITICAL"}}]}`, score)
	s += fmt.Sprintf(`,"affected":[{"affectedData":[{"vendor":"vendor","product":%q,"versions":[{"version":"0","status":"affected"}]}]}]`, product)
	if kevAdded != "" {
		s += fmt.Sprintf(`,"cisaExploitAdd":%q`, kevAdded)
	}
	return s
}

// 一轮同步里：NVD 新插入的高分 / 自带在野利用标记的、KEV 目录这次新进的，都收；低分的、只是更新的不收。
func TestVulnIntelSyncerNotableThroughARound(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000}
	fake.cves = []fakeCVE{
		{id: "CVE-2099-9211", published: viUTC(2024, 5, 1, 0), modified: viNow, extra: nvdExtra(9.8, "tomcat", "")},
		{id: "CVE-2099-9212", published: viUTC(2024, 5, 1, 0), modified: viNow, extra: nvdExtra(4, "tomcat", "")},
		{id: "CVE-2099-9213", published: viUTC(2024, 5, 1, 0), modified: viNow, extra: nvdExtra(0, "tomcat", "2024-05-01")},
	}
	fake.kevIDs = []string{"CVE-2099-9212"}
	sy := viTestSyncer(t, m.pg, fake, viNow)
	sy.hintMinCVSS = vulnIntelDefaultHintCVSS // 生产路径由一轮开头的设置给；这里按缺省给
	if err := viRun(t, sy); err != nil {
		t.Fatal(err)
	}
	if want := []string{"CVE-2099-9211", "CVE-2099-9213", "CVE-2099-9212"}; !slices.Equal(sy.notable, want) {
		t.Fatalf("这一轮该收的：\n got %q\nwant %q", sy.notable, want)
	}
	// 六小时后再跑一轮：NVD 把这三条又给了一遍（是更新）、KEV 目录重取（都已经在目录里），没有新进来的。
	sy2 := viTestSyncer(t, m.pg, fake, viNow.Add(vulnintelKEVEvery+time.Minute))
	sy2.hintMinCVSS = vulnIntelDefaultHintCVSS
	if err := viRun(t, sy2); err != nil {
		t.Fatal(err)
	}
	if len(sy2.notable) != 0 {
		t.Fatalf("只是更新的、已经在 KEV 目录里的不该收：%q", sy2.notable)
	}
}

// Server 层的一轮同步跑完之后，收下来的 CVE 会变成相关任务的提醒；引擎没接上（nil）的实例也不崩。
func TestVulnIntelRoundHintsTasks(t *testing.T) {
	m := viSyncTestDB(t)
	e := NewEngine(m)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000}
	day := viUTC(2024, 5, 1, 0)
	fake.cves = []fakeCVE{
		{id: "CVE-2099-9221", published: day, modified: day, extra: nvdExtra(9.8, "tomcat", "")},
		{id: "CVE-2099-9222", published: day, modified: day, extra: nvdExtra(4, "tomcat", "")},
	}
	fake.kevIDs = []string{"CVE-2099-9222"}
	task := newProfileContextTask(t, m, e, "general", "standard")
	url := fmt.Sprintf("https://hint-round-%s.example.com/", task.ID)
	if _, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: url, Technologies: []string{"Apache-Tomcat"}, TaskID: mustParseTaskID(t, task.ID),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE url = $1`, url) })
	s := &Server{m: m, engine: e, vulnIntel: newVulnintelRuntime()}
	feeds := viTestFeeds(t, fake)
	s.vulnIntel.newFeeds = func(vulnintelSettings) (*vulnintelFeeds, error) { return feeds, nil }

	if err := s.runVulnIntelRound(t.Context()); err != nil {
		t.Fatal(err)
	}
	evs := task.drainTriggers()
	// 9221 是 NVD 新插入的高分，9222 是这次才进 KEV 目录的；都要在。
	if len(evs) != 1 || evs[0].Kind != agent.TriggerVulnIntel ||
		!strings.Contains(evs[0].Detail, "CVE-2099-9221") || !strings.Contains(evs[0].Detail, "CVE-2099-9222") {
		t.Fatalf("一轮同步之后，资产上有 tomcat 的任务应收到一条提醒：%+v", evs)
	}
	if !woke(task) {
		t.Fatal("没有意图在跑：一轮同步之后应立刻唤醒规划者")
	}

	// 引擎没接上的实例（只连库的轻量 Server）：下一轮又有新进来的高分 CVE，跑到提醒这一步不崩。
	s.engine = nil
	fake.cves = append(fake.cves, fakeCVE{id: "CVE-2099-9223", published: day, modified: time.Now().UTC(), extra: nvdExtra(9.8, "tomcat", "")})
	if err := s.runVulnIntelRound(t.Context()); err != nil {
		t.Fatalf("没有引擎的一轮不该报错：%v", err)
	}
	if got := viState(t, m.pg, "nvd"); got.Phase != vulnintelPhaseIncremental {
		t.Fatalf("第二轮应是增量：%+v", got)
	}
}
