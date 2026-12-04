package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// FofaScoutAgentKey 是专职 FOFA 资产收集 agent 的 key；意图路由
// （agent/tools.go intentAgentAllowlist）、slot 装配（engine.Run）与
// 本 seed 使用同一字面量。
const FofaScoutAgentKey = "fofa_scout"

// FofaScoutSlotName 是任务内 fofa_scout 专属 worker slot 的名字（认领
// 记录里的 owner），与普通 work#N、pinned slot 平级。
const FofaScoutSlotName = "fofa#1"

const (
	fofaScoutSeedFlag     = "fofa_scout_seed_v1"
	fofaScoutPromptMarker = "fofa-scout-routing-v1"
	fofaScoutLockID       = 7337741011
)

// planner 追加段：FOFA 资产收集意图必须路由给专职 agent。
// 传参方式必须写明（2026-11-19 task 24 教训——planner 只把「专职执行」写进 summary
// 而 add_intent 未传 agent 参数，意图被普通 worker 领走）。已有生产库的参数传法
// 纠偏段经 fofa-scout-routing-v2 标记另行幂等追加；新库 seed 直接得到完整版。
const fofaScoutPlannerExtra = `<!-- fofa-scout-routing-v1 -->
## FOFA 资产收集路由（专职 agent）

FOFA 资产收集类意图（测绘搜资产/根域资产盘点/备案与指纹扩面等）**必须**在 add_intent 时带 agent="fofa_scout"——由专职 FOFA agent 认领执行，产出资产自动归属本任务。普通探索/测试意图一律不传 agent。
**传参方式**：路由靠 add_intent 的 agent 参数（单条传顶层、批量传 intents 元素同名字段），不是 summary 文本——不传参数，专职 slot 看不见这条意图，会被普通 worker 领走。`

// worker 追加段：FOFA 数据以专职 agent 产出为准，存疑时仅小查询验证。
const fofaScoutWorkerExtra = `<!-- fofa-scout-routing-v1 -->
## FOFA 数据口径（专职 agent 产出为准）

FOFA 资产收集已由专职 agent（fofa_scout）负责，planner 会把收集意图路由给它。你拿到它入库的资产直接用。仅当对其结果**存疑**时可以自行调 get_alerts 验证：只用已知资产控制式做单次小查询确认，禁止批量收集或翻页——那是专职 agent 的职责。`

// seedFofaScout 幂等播种专职 FOFA agent。核心段（agents 行 + 提示词 v1）由
// settings flag 保护只跑一次；工具绑定 / MCP 与 skill 可见性 / planner+worker
// 提示词追加全部幂等、每次启动执行——外部清理（如库回填、手工删行）后重启即自愈。
func (s *Server) seedFofaScout() error {
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(fmt.Sprintf(`SELECT pg_advisory_xact_lock(%d)`, fofaScoutLockID)); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, fofaScoutSeedFlag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done != "true" {
		var id int64
		err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
VALUES ($1,'FOFA 资产收集','专职 FOFA 资产收集：认领 agent="fofa_scout" 路由意图，收集资产并归属当前任务。','worker',false,true)
ON CONFLICT (key) DO NOTHING RETURNING id`, FofaScoutAgentKey).Scan(&id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if id > 0 {
			var pid int64
			if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
			VALUES ($1,1,$2,'内置默认','system') RETURNING id`, id, agent.FofaScoutDefaultPrompt).Scan(&pid); err != nil {
				return err
			}
			if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true')
		ON CONFLICT(key) DO UPDATE SET value='true'`, fofaScoutSeedFlag); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.applyFofaScoutBindings()
}

// applyFofaScoutBindings 每次启动幂等执行：工具绑定、MCP/skill 可见性、
// planner/worker 提示词路由段追加。
func (s *Server) applyFofaScoutBindings() error {
	// 资产收集核心工具对 fofa_scout 开放（AddAgentToToolBinding 自带去重）；search_poc 让它识别出
	// 产品后能顺手查本地 PoC 库（依赖 seedPocTools 先把行播好，启动顺序见 server.go）。
	if err := s.m.pg.AddAgentToToolBinding(FofaScoutAgentKey, []string{
		"insert_assets", "list_assets", "list_companies", "record_fact", "record_intelligence",
		agent.PocToolName,
	}); err != nil {
		return err
	}
	// MCP 可见性：fofa server 直授 fofa_scout 与 worker（worker=存疑验证通道，
	// 与 clown-src 去 fofa 后的收窄配套）。
	if _, err := s.m.pg.Exec(`INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name)
SELECT a.id, 'mcp', m.id, '' FROM agents a JOIN mcp_servers m ON m.name='fofa'
WHERE a.key IN ($1, 'worker') AND m.enabled
ON CONFLICT DO NOTHING`, FofaScoutAgentKey); err != nil {
		return err
	}
	// skill 可见性：fofa-src（新专职知识库）与 web-fingerprint-fofa 归 fofa_scout；
	// 其余 agent 的 web-fingerprint-fofa 收窄。
	if _, err := s.m.pg.Exec(`INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT a.id, v.skill, true FROM agents a
CROSS JOIN (VALUES ('fofa-src'), ('web-fingerprint-fofa')) AS v(skill)
WHERE a.key=$1
ON CONFLICT DO NOTHING`, FofaScoutAgentKey); err != nil {
		return err
	}
	if _, err := s.m.pg.Exec(`UPDATE agent_skill_visibility SET enabled=false
WHERE skill_name='web-fingerprint-fofa' AND enabled
AND agent_id <> (SELECT id FROM agents WHERE key=$1)`, FofaScoutAgentKey); err != nil {
		return err
	}
	return s.appendFofaRoutingPrompts()
}

// appendFofaRoutingPrompts 给 planner/worker 的当前提示词追加路由/存疑纪律段。
// 幂等：模板已含标记则跳过；走 SavePrompt version+1（不原地 UPDATE）。
func (s *Server) appendFofaRoutingPrompts() error {
	extras := map[string]string{
		"planner": fofaScoutPlannerExtra,
		"worker":  fofaScoutWorkerExtra,
	}
	for key, extra := range extras {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			continue // agent 缺失不阻塞启动
		}
		tmpl, err := s.m.pg.CurrentPrompt(a.ID)
		if err != nil || strings.TrimSpace(tmpl) == "" {
			continue
		}
		if strings.Contains(tmpl, fofaScoutPromptMarker) {
			continue
		}
		if _, err := s.m.pg.SavePrompt(a.ID, strings.TrimRight(tmpl, "\n")+"\n\n"+extra+"\n",
			"FOFA 路由/存疑纪律追加（fofa_scout 自动）", "system"); err != nil {
			return err
		}
	}
	// planner 参数传法纠偏段（v1 段已在、v2 段缺失的库幂等补齐）。
	if a, err := s.m.pg.GetAgentByKey("planner"); err == nil && a != nil {
		if tmpl, err := s.m.pg.CurrentPrompt(a.ID); err == nil && tmpl != "" {
			hasV1 := strings.Contains(tmpl, fofaScoutPromptMarker)
			hasV2 := strings.Contains(tmpl, "fofa-scout-routing-v2")
			if hasV1 && !hasV2 {
				if _, err := s.m.pg.SavePrompt(a.ID, strings.TrimRight(tmpl, "\n")+"\n\n"+fofaScoutPlannerParamFix+"\n",
					"FOFA 路由传参纠偏（fofa_scout 自动）", "system"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// fofaScoutPlannerParamFix 是 planner 的参数传法纠偏段（task 24 教训）：已有
// v1 路由段但缺 v2 标记的库，启动时幂等补齐——防 planner 只把「专职执行」写进
// summary 而 add_intent 不传 agent 参数。
const fofaScoutPlannerParamFix = `<!-- fofa-scout-routing-v2 -->
## FOFA 路由的传参方式（2026-11-19 实战纠偏）

路由靠 **add_intent 的 ` + "`agent`" + ` 参数**（单条传顶层、批量传 intents 元素同名字段），不是 summary 文本——FOFA 资产收集意图必须在参数里带 agent="fofa_scout"，不传参数意图会被普通 worker 领走。`

// fofaScoutAgentEnabled 报告专职 agent 是否应装配 slot：agent 行存在且启用。
// slot 注入（engine.Run）每次任务启动都问询，禁用即退化为无 slot 的常态。
func (m *Manager) fofaScoutAgentEnabled() bool {
	a, err := m.pg.GetAgentByKey(FofaScoutAgentKey)
	return err == nil && a != nil && a.Enabled
}
