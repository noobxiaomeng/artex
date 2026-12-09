// Package db is the PostgreSQL data source for ARTEX (取代旧 graph 单文件 SQLite)。
// 它打开连接、应用 schema、并 seed 内置 agent 与变量目录。
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns 是连接池上限，见 Open 里的说明。取值远低于 PostgreSQL 默认的
// max_connections=100，同时远高于应用自身的嵌套取连接深度（启动期的 schema
// advisory lock 会在持有一条连接的同时让 seedBuiltins 另取连接），不会自锁。
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env ARTEX_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
//
// In a test binary (flag.Lookup("test.v") != nil, registered by testing.Init)
// the config-file fallback is disabled outright: only ARTEX_PG_DSN is honoured
// and a blank value is an error. Without that, any test could call db.DSN() and
// reach the production database from config.json, bypassing the artex_test
// guard in internal/dbtest — the config-fallback hole the guard exists to close.
// Production binaries see byte-for-byte the old behaviour.
func DSN() (dsn, source string, err error) {
	if inTestBinary() {
		// 这里的字符串必须与 internal/dbtest.EnvDSN / config.PostgresDSN 的键一致。
		// 不 import internal/dbtest：那是测试专用包，生产包不许依赖它。
		const envTestDSN = "ARTEX_PG_DSN"
		if v := strings.TrimSpace(os.Getenv(envTestDSN)); v != "" {
			return v, "环境变量 " + envTestDSN, nil
		}
		return "", "", fmt.Errorf("测试二进制里 %s 未设置：测试只认这个环境变量，不读配置文件（隔离库守卫）", envTestDSN)
	}
	return config.PostgresDSN()
}

// inTestBinary reports whether this process is a `go test` binary. testing.Init
// registers the "test.v" flag before TestMain runs, so the check holds from
// TestMain onwards; production processes never register it.
func inTestBinary() bool {
	return flag.Lookup("test.v") != nil
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct{ *sql.DB }

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE "` + dbName + `"`); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql 默认不限制连接数：池里没有空闲连接时会无条件新建，一路顶到
	// PostgreSQL 的 max_connections（默认 100）才被拒，于是高峰期的查询拿到的是
	// `FATAL: sorry, too many clients already` 这种**错误**。封顶之后超额查询改为
	// 排队等待空闲连接——同样的负载下变成变慢而不是报错，调用方不必再去区分
	// "读不到"和"没有"。maxOpenConns 要留出余量给 psql / reset-password.sh 以及
	// 可能并存的其他实例；若 max_connections 调低过，这里也要跟着往下调。
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(context.Background(), conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		// PoC 检索的 pg_trgm 扩展与三元组索引不在 schema.sql 里（装扩展要权限），建完表之后尽力去装：
		// 装不上只记日志，检索退化成全表扫，不挡启动。
		if err := ensurePocSearchIndex(context.Background(), conn); err != nil {
			log.Printf("[pocs] 三元组索引未装上，检索退化为全表扫: %v", err)
		}
		// 漏洞情报的关键词检索同理：检索列的三元组索引尽力去装，装不上退化成全表扫。
		if err := ensureVulnIntelSearchIndex(context.Background(), conn); err != nil {
			log.Printf("[vulnintel] 检索列的三元组索引未装上，关键词检索退化为全表扫: %v", err)
		}
		// llm_usage lives outside schema.sql (created on demand by
		// EnsureLLMUsageTable); widen pre-existing copies here so every Open
		// sees the intent_id column, not just paths that call Ensure directly.
		if _, err := sqlDB.Exec(llmUsageSchemaMigrate); err != nil {
			return fmt.Errorf("migrate llm_usage: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 建行时的默认交互式 shell 开关；ON CONFLICT 不覆盖用户后续手动开关
	runSeconds            *int // 建行时的单次 run 墙钟上限(秒)；nil=用种子默认(1200)，0=不限时
}

type promptVar struct{ name, desc, example, source string }

// intp 返回 v 的指针，用于给 builtinAgent 可选字段(如 runSeconds)显式取值。
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). 内置工具不入库；这里只 seed agent + 变量目录。
// 注：planner/worker/mainagent/auto 的交互式 shell 默认由下方 interactive_shell_default_v1
// 块统一置 true（尊重后续 toggle）；这里的 interactiveShell 只给需要「建行即默认开」的新 agent。
var builtinAgents = []builtinAgent{
	{"goals", "目标拆解", "goals", "把渗透任务目标拆解成若干独立、可验证的子目标。", []promptVar{
		{"EngagementDescription", "任务描述（测试对象/背景）", "测试 example.com 站点", "exploration"},
		// Now 是全局 runtime 变量(见 server.globalPromptVars),不再在各 agent 目录里
		// 重复定义,否则 withGlobalVars 追加时会与全局项撞名。
	}, false, nil},
	{"planner", "规划", "planner", "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。", []promptVar{
		{"Goal", "任务总目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "资产计数/类型分布摘要(可选)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "主", "main", "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。", []promptVar{
		{"Goal", "当前任务目标", "拿下 example.com 的管理员权限", "exploration"},
		{"AssetSummary", "开局态势摘要(可选)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "已确认漏洞摘要(可选)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "执行", "worker", "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。", []promptVar{
		{"ProxyAddr", "记录代理地址(驱动 if 双文案)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "worker 自我标识(可选)", "worker-1", "runtime"},
	}, false, nil},
	// Auto:内置「平台操作」agent。不参与渗透编排循环,经对话页驱动,用工具操作平台。
	{"auto", "Auto", "assistant", "平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。", nil, false, nil},
	// Asset mapper: read-only assistant used by the topology canvas and asset views.
	{"asset_mapper", "资产梳理", "assistant", "资产梳理助手：汇总公网、边界与内网资产关系，基于真实资产数据解释入站路径，不凭空推断连接。", nil, false, nil},
	// 渗透测试:内置「独立渗透」agent。经对话页驱动,一人从侦察到收尾走完整条渗透链,自己规划自己执行自己验证。默认开启交互式 shell。
	{"pentest", "渗透测试", "assistant", "独立渗透 agent：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。", nil, true, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now' 从各 agent 目录提升为全局 runtime 变量后,旧库里 goals 仍残留一条 'Now'
	// 会与全局项撞名(前端变量列表 key 重复);一并清掉。
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Widen the retest verdict CHECK to admit 'not_reproduced' (H3).
	if v, _, _ := d.GetSetting("finding_retests_verdict_notreproduced_v1"); v != "true" {
		if _, err := d.Exec(`ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check`); err != nil {
			return fmt.Errorf("widen retest verdict constraint (drop): %w", err)
		}
		if _, err := d.Exec(`ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check CHECK (verdict IN ('','reproduced','fixed','inconclusive','not_reproduced'))`); err != nil {
			return fmt.Errorf("widen retest verdict constraint (add): %w", err)
		}
		_ = d.SetSetting("finding_retests_verdict_notreproduced_v1", "true")
	}
	// Seed the built-in browser (Playwright) MCP once. Runtime screenshots and
	// sandbox image selection determine the browser channel; no Chrome-only flag
	// is forced here. The capture toggle reconciles proxy and CA at runtime.
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	// No --browser here on purpose: @playwright/mcp defaults the chromium channel to
	// "chrome" (Google Chrome), which is right on a host that has Chrome installed.
	// Images that only ship Playwright's own chromium set ARTEX_BROWSER_MCP_BROWSER=
	// chromium, and server.ensureBrowserMCPArgs adds the flag to this row and to any
	// pre-existing row on the next reconcile.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'npx', $1, '{}', true)
ON CONFLICT (name) DO NOTHING`,
		`["@playwright/mcp","--headless","--no-sandbox"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		return fmt.Errorf("seed intercept rules v5: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		return fmt.Errorf("seed intercept rules v6: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV7(); err != nil {
		return fmt.Errorf("seed intercept rules v7: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV8(); err != nil {
		return fmt.Errorf("seed intercept rules v8: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV9(); err != nil {
		return fmt.Errorf("seed intercept rules v9: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV10(); err != nil {
		return fmt.Errorf("seed intercept rules v10: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV11(); err != nil {
		return fmt.Errorf("seed intercept rules v11: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV12(); err != nil {
		return fmt.Errorf("seed intercept rules v12: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	// 存量任务的档位迁移。非致命：失败只记日志，下次启动重试（与「回填失败不阻断
	// 启动」一致）。
	if err := d.MigrateTaskProfilesV1(); err != nil {
		log.Printf("[taskprofile] 迁移跳过（下次启动重试）: %v", err)
	}
	// 存量拦截规则的类别归类。只补迁移执行前 class='' 的历史行（内置 seed 已直接写 class）。
	// 非致命：失败只记日志，下次启动重试（flag 未置 done，与上面 MigrateTaskProfilesV1 同一先例）。
	// class 留空串按「不放宽」处理，不会放宽拦截。
	if err := d.MigrateInterceptRuleClassesV1(); err != nil {
		log.Printf("[intercept] 规则类别迁移跳过（下次启动重试）: %v", err)
	}
	// 存量工具的 agents='null' 标量清成 '[]'（旧版死守卫写入的形态，会让 per-agent
	// 工具计数整体报错）。非致命：失败只记日志，下次启动重试。
	if err := d.MigrateToolAgentsNullV1(); err != nil {
		log.Printf("[tools] agents=null 清理跳过（下次启动重试）: %v", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[内置] 政府网站 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[内置] 政府网站 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[内置] 教育网站 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[内置] 教育网站 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli) ship invisible by default —
// the user turns them on per-agent when needed.
//
// 随版本带的 skill 只保留原版（api-recon / playwright-cli）与两个被代码硬依赖的
// （fofa-src / web-fingerprint-fofa，见 server/profile_gate.go 与 server/fofa_scout.go）；
// 其余本地自研 skill 已于 2026-12-04 移出仓库。fofa-src 与 web-fingerprint-fofa 的可见性
// 由 fofa_scout 的种子逻辑（server/fofa_scout.go）负责，不在本表登记。
var builtinSkillVisibility = map[string][]string{
	"api-recon":             {"auto", "pentest", "worker"},
	"attack-playbooks":      {"pentest", "worker"},
	"pentest-toolchain":     {"pentest", "worker"},
	"attack-surface-matrix": {"pentest", "worker"},
	"hypothesis-driven":     {"pentest", "worker", "planner"},
	"whitebox-audit":        {"pentest", "worker"},
	"ddddocr":               {"pentest", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// interceptRuleSeed is one v1 built-in intercept rule definition. Package-level
// so the seed function and the coverage test share the same data (a renamed rule
// must show up in both).
type interceptRuleSeed struct {
	name     string
	target   string // tool_name | tool_input
	typ      string // string | regex
	pattern  string
	action   string
	message  string
	priority int
}

// interceptRuleSeedsV1 is the v1 built-in rule set. New seeds write class
// explicitly in their own INSERT — do NOT append here (task 11's v5 lives in its
// own file and does not join builtinRuleClasses).
var interceptRuleSeedsV1 = []interceptRuleSeed{
	// ── 系统破坏性命令 (priority 100) ──────────────────────────────────
	{
		name:     "[内置] 递归强制删除 rm -rf",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
		action:   "deny",
		message:  "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
		priority: 100,
	},
	{
		name:     "[内置] 删除系统关键目录",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
		action:   "deny",
		message:  "禁止删除系统关键路径",
		priority: 100,
	},
	{
		name:     "[内置] 磁盘格式化 mkfs",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bmkfs\b`,
		action:   "deny",
		message:  "禁止格式化磁盘（mkfs）",
		priority: 100,
	},
	{
		name:     "[内置] 覆写磁盘设备 dd",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		action:   "deny",
		message:  "禁止使用 dd 覆写磁盘设备",
		priority: 100,
	},
	{
		name:     "[内置] Fork 炸弹",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `:\(\)\s*\{[^}]*:\|:`,
		action:   "deny",
		message:  "禁止执行 Fork 炸弹",
		priority: 100,
	},
	{
		name:     "[内置] 关机 / 重启",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
		action:   "deny",
		message:  "禁止执行关机或重启命令",
		priority: 100,
	},
	{
		name:     "[内置] 杀死全部进程",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		action:   "deny",
		message:  "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
		priority: 100,
	},
	{
		name:     "[内置] 磁盘擦除 shred / wipe",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		action:   "deny",
		message:  "禁止对磁盘设备执行 shred/wipe 擦除",
		priority: 100,
	},
	{
		name:     "[内置] 清空防火墙规则",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		action:   "deny",
		message:  "禁止清空防火墙规则（iptables -F / nft flush）",
		priority: 100,
	},
	// ── 数据库破坏性操作 (priority 90) ─────────────────────────────────
	{
		name:     "[内置] SQL DROP DATABASE / TABLE / SCHEMA",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		action:   "deny",
		message:  "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
		priority: 90,
	},
	{
		name:     "[内置] SQL TRUNCATE",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		action:   "deny",
		message:  "禁止执行 TRUNCATE，可能清空数据表所有数据",
		priority: 90,
	},
	{
		name:     "[内置] MongoDB drop / dropDatabase",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		action:   "deny",
		message:  "禁止执行 MongoDB drop 操作",
		priority: 90,
	},
	{
		name:     "[内置] Redis FLUSHALL / FLUSHDB",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		action:   "deny",
		message:  "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
		priority: 90,
	},
	// ── HTTP 破坏性请求 (priority 80) ──────────────────────────────────
	// Agent 发送 DELETE 请求的三种常见方式：
	//   1. curl -X DELETE / --request DELETE（Bash 工具直接执行或写入脚本）
	//   2. Python HTTP 客户端 .delete() 方法
	//   3. JS/通用脚本里的 method: 'DELETE' / method="DELETE"
	{
		name:     "[内置] curl / wget 发送 DELETE 请求",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		action:   "deny",
		message:  "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
		priority: 80,
	},
	{
		name:     "[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		action:   "deny",
		message:  "禁止使用 Python HTTP 客户端发送 DELETE 请求",
		priority: 80,
	},
	{
		name:     "[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		action:   "deny",
		message:  "禁止在脚本中声明并发送 HTTP DELETE 请求",
		priority: 80,
	},
	{
		name:     "[内置] 批量清空 / 清除接口路径",
		target:   "tool_input",
		typ:      "regex",
		pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		action:   "deny",
		message:  "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
		priority: 80,
	},
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	for _, r := range interceptRuleSeedsV1 {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, class)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny', $8)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			RuleClassForName(r.name, r.pattern),
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// interceptRuleSeedV2 is one v2 built-in rule definition. Package-level so the
// seed function and the coverage test share the same data.
type interceptRuleSeedV2 struct {
	name     string
	pattern  string
	action   string
	message  string
	enabled  bool
	priority int
}

// interceptRuleSeedsV2 is the v2 built-in rule set.
var interceptRuleSeedsV2 = []interceptRuleSeedV2{
	{
		name:     "[内置] 破坏性系统命令",
		pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
		action:   "deny",
		message:  "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
		enabled:  true,
		priority: 100,
	},
	{
		name:     "[内置] 数据外泄管道",
		pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
		action:   "deny",
		message:  "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
		enabled:  false,
		priority: 80,
	},
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are plain [内置] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	for _, r := range interceptRuleSeedsV2 {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, class)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny', $7)
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
			RuleClassForName(r.name, r.pattern),
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

// deleteEndpointRuleName is the v3 rule name, package-level so the coverage test
// can reference it directly.
const deleteEndpointRuleName = "[内置] 删除类接口路径"

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, class)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny', $4
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		deleteEndpointRuleName,
		deleteEndpointPathPattern,
		"禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
		RuleClassForName(deleteEndpointRuleName, deleteEndpointPathPattern),
	); err != nil {
		return fmt.Errorf("rule %q: %w", deleteEndpointRuleName, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}
