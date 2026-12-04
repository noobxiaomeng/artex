package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件是任务 15 的换档接口与失效钩子：
//   - putTaskProfile：PUT /api/tasks/{id}/profile，预览（400 need_confirm）+ 确认（原子换档 + 审计 + 告知）。
//   - taskProfileDiffs：预览时逐项列出会变的判定字段（纯函数）。
//   - applyProfileRuntimeSwitch：换档成功后先清旧档缓存、再按库重建 Runtime（R11 失效钩子）。
//
// 判定字段的真值来源是 DB 里的当前快照（契约裁定 2）：接口只经 db.SwitchTaskProfile 落库，
// 不在这里自己拼快照、不切模式、不改其它列。

// normalizeStance 归一执行口径：去空白，空串按 standard（与 db.NormalizeTaskProfile 一致）。
func normalizeStance(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return db.StanceStandard
	}
	return s
}

// putTaskProfile 处理带上确认的换档接口。body {"profile":string,"stance":string,"confirm":bool}。
//   - confirm 缺省/false：预览。目标档与口径与当前完全一致 → 200 changed:false（同档不弹确认）；
//     否则回 400 {"need_confirm":true,"from":…,"to":…,"diffs":[…]}（**不带 error 键**，前端按此解析）。
//   - confirm true：真正换档。同档再次确认 → 200 changed:false（不写审计/告知、不刷缓存/句柄）；
//     否则落库 + 审计 + 告知，再刷新执行上下文与内存句柄，回 200 changed:true。
//     例外：同档但快照读不出 → 不换档，按当前档重建快照，回 200 changed:true、repaired:true。
func (s *Server) putTaskProfile(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	var req struct {
		Profile string `json:"profile"`
		Stance  string `json:"stance"`
		Confirm bool   `json:"confirm"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	// 未知档位与非法口径都在这里落 400（遗留 86：归一化失败一律 400，不落 500）。
	// 未知档位额外附可用档位清单（step 6 / 17 号前端据此渲染），非法口径只回普通 error。
	key, stanceOut, err := db.NormalizeTaskProfile(req.Profile, req.Stance, "")
	if err != nil {
		if errors.Is(err, taskprofile.ErrUnknownProfile) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": err.Error(), "profiles": taskprofile.Keys(),
			})
			return
		}
		writeErr(w, 400, err.Error())
		return
	}
	def, lerr := taskprofile.Load(key)
	if lerr != nil {
		// key 已被上一步校验过，理论上不会出错；真出错属服务端问题，回 500。
		writeErr(w, http.StatusInternalServerError, lerr.Error())
		return
	}

	if !req.Confirm {
		s.previewTaskProfile(w, id, key, stanceOut, def)
		return
	}
	s.confirmTaskProfile(w, id, key, stanceOut, def)
}

// previewTaskProfile 走预览分支：算出 from/to/diffs，回 400 need_confirm；同档同口径回 200 changed:false。
func (s *Server) previewTaskProfile(w http.ResponseWriter, id int64, key, stanceOut string, def *taskprofile.Definition) {
	tp, gerr := s.m.pg.GetTaskProfile(id)
	if errors.Is(gerr, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	// 同档且同口径 → 200 changed:false（不弹确认，遗留 89）。
	if gerr == nil && tp != nil && tp.Key == key && normalizeStance(tp.Stance) == stanceOut {
		writeJSON(w, 200, map[string]any{
			"ok": true, "changed": false, "profile": key, "stance": stanceOut,
		})
		return
	}

	// 否则算 diffs。坏旧档时 GetTaskProfile 返回 nil + ErrTaskProfileSnapshotMissing（遗留 82）——
	// tp 可能是 nil，不能直接解引用；用一次轻量查询补 from 的档位/口径（版本留空）。
	curKey, curVersion, curStance := "", "", db.StanceStandard
	var oldDef *taskprofile.Definition
	if gerr == nil && tp != nil {
		curKey, curVersion, curStance, oldDef = tp.Key, tp.Version, normalizeStance(tp.Stance), tp.Definition
	} else {
		var rawStance string
		if qerr := s.m.pg.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,'') FROM tasks
 WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&curKey, &rawStance); qerr != nil {
			if errors.Is(qerr, sql.ErrNoRows) {
				writeErr(w, http.StatusNotFound, "task not found")
				return
			}
			writeErr(w, http.StatusInternalServerError, qerr.Error())
			return
		}
		curStance = normalizeStance(rawStance) // 版本留空
	}

	diffs := taskProfileDiffs(oldDef, def, curStance, stanceOut)
	if oldDef == nil && curKey == key && curStance == stanceOut {
		// 同档但快照读不出：确认不会换档，只是按当前档重建快照。不列档位差异（档位没变）。
		diffs = []string{"当前档位快照读不出，任务无法启动；确认后将按当前档位重建快照（档位与口径不变）"}
	}
	// 注意：预览 400 用 writeJSON 而不是 writeErr——响应体里没有 error 字段，17 号按此解析。
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"need_confirm": true,
		"from":         map[string]string{"profile": curKey, "version": curVersion},
		"to":           map[string]string{"profile": key, "version": def.Version},
		"diffs":        diffs,
	})
}

// confirmTaskProfile 走确认分支：原子换档 + 审计 + 告知，再失效钩子 + 内存句柄刷新。
func (s *Server) confirmTaskProfile(w http.ResponseWriter, id int64, key, stanceOut string, def *taskprofile.Definition) {
	res, serr := s.m.pg.SwitchTaskProfile(id, key, stanceOut, "human")
	if serr != nil {
		switch {
		case errors.Is(serr, taskprofile.ErrUnknownProfile):
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": serr.Error(), "profiles": taskprofile.Keys(),
			})
		case errors.Is(serr, db.ErrTaskProfileScopeUnfrozen):
			writeErr(w, http.StatusConflict, serr.Error())
		default:
			writeErr(w, http.StatusInternalServerError, serr.Error())
		}
		return
	}
	if res == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	// 同档重复确认：库里的档位/口径没变 → 200 changed:false，不刷缓存/句柄、不留痕（R10）。
	if !res.Changed {
		writeJSON(w, 200, map[string]any{
			"ok": true, "changed": false, "profile": key, "stance": stanceOut,
		})
		return
	}
	// 真正换档成功：先清旧档缓存、按库重建执行上下文（R11 失效钩子），再刷新内存句柄。
	// 两者都只在失败时记日志，不拦已经提交的库写入。同档修复快照走同一条路：原来装不出的
	// 档位 Runtime 要按重建后的快照装回来，任务才能重新启动。
	s.applyProfileRuntimeSwitch(id)
	if err := s.refreshTaskProfileView(id, key); err != nil {
		log.Printf("[taskprofile] task %d 换档后刷新内存句柄失败（库已写入 %q）：%v", id, key, err)
	}
	body := map[string]any{
		"ok":      true,
		"changed": true,
		"from":    map[string]string{"profile": res.FromProfile, "version": res.FromVersion},
		"to":      map[string]string{"profile": res.ToProfile, "version": res.ToVersion},
		"stance":  res.Stance,
		"effects": map[string][]string{
			"immediate": {"拦截规则动作", "范围判定", "审批超时", "低危闸"},
			"next_run":  {"提示词", "工具", "技能", "MCP", "换档告知"},
		},
	}
	if res.Repaired {
		// 同档修复：档位与口径都没变，没有任何东西「换成别的」，只多一个 repaired 标记。
		body["repaired"] = true
		body["effects"] = map[string][]string{"immediate": {}, "next_run": {}}
	}
	writeJSON(w, 200, body)
}

// applyProfileRuntimeSwitch 是「换档后 worker/planner 仍拿旧档」的失效钩子（R11）。
//
// 顺序不能反：先 lastProfileRuntime.Delete 清旧档，再经 profileRuntimeForTask 按库重建
// （重建成功会自动 Store，先 Store 再 Delete 等于白做）。重建失败时缓存已清、**不回写旧档**
// （旧档可能比新档宽）；拿不到就失效关闭：把任务停成与启动判点同一形态的持久暂停
// （parkProfileStartBlocked → paused_by_profile_gate），绝不让这一轮继续用 ctx 上残留的
// 旧档 Runtime 跑（三张禁用表、规则动作、审批超时都还是旧档的，与「换到更严的档不会变宽」
// 直接冲突）。
//
// 「重建执行上下文」的口径：execCtx 里那份 ctx 本身不带 Runtime，Runtime 是每次调 execContextFor
// 时由 withCachedProfileRuntime 从进程缓存补挂。所以「清缓存 + 按库重建缓存」之后，下一次
// execContextFor（planner 下一轮、worker 下一次领意图）就带新档。**不删 execCtx、不 cancelExec**：
// 删了会让 e.execCancel 被覆盖、在跑那轮取消不掉；cancelExec 会直接打断在跑那一轮（设计 §10.7 允许它跑完）。
//
// 本次运行的 Runtime（runProfiles）要覆盖成重建出来的新档，而不是一删了事：
// withCachedProfileRuntime 的优先级 ① 靠它把新档交给 planner/worker，优先级 ② 只认
// 「手上那份就是缓存里同一个对象」。删掉之后同档换口径（Key/Version 都不变）时旧指针会
// 顺着 loop ctx / execCtx 派生链被当成「还是这一档」继续用，换档等于没发生。新换档的告知
// 存在 DB 列，仍由下一次真正启动的 withRunProfileNotice 取（这里存的是无告知的纯快照值）。
func (s *Server) applyProfileRuntimeSwitch(id int64) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	key := strconv.FormatInt(id, 10)
	lastProfileRuntime.Delete(key) // R11 第一步：清掉旧档缓存
	if s.engine != nil {
		s.engine.runProfiles.Delete(key)
	}
	task, ok := s.m.Task(key)
	if !ok || task == nil {
		return // 不在内存里（已删/从未加载）：缓存已清，无需重建
	}
	rt, err := profileRuntimeForTask(s.m.pg, task) // R11：复用 profileRuntimeForTask（一次读库、自己写缓存、带口径）
	if err != nil {
		log.Printf("[taskprofile] task %d 换档后重建 Runtime 失败（缓存已清，本任务拿不到档位）: %v", id, err)
		// 失效关闭：任务带着旧档 Runtime 继续跑等于把新档的收紧项全部丢掉。落成持久暂停，
		// 修好快照后点继续即可重启（与 Engine.Run 的拒绝启动同一形态）。
		if s.engine != nil {
			s.engine.parkProfileStartBlocked(task, err)
		}
		return
	}
	if rt == nil {
		// GetTaskProfile(...).Key == ""（未挂档位的老任务）：不需要 Runtime，缓存保持已清状态。
		return
	}
	// 成功分支里 profileRuntimeForTask 已经 lastProfileRuntime.Store，这里把「本次运行的
	// Runtime」也换成新档（无告知的纯快照值），让优先级 ① 立刻把它交给 planner/worker。
	if s.engine != nil {
		s.engine.runProfiles.Store(key, rt)
	}
}

// taskProfileDiffs 逐项对比两个档位定义的判定字段，相同项不列出。from==nil 表示旧快照读不出，
// 首行给出说明，其后是目标档相对「默认（零值）」的非默认项各一行（遗留 82）。
func taskProfileDiffs(from, to *taskprofile.Definition, fromStance, toStance string) []string {
	if to == nil {
		return nil
	}
	lines := []string{}
	append := func(s string) { lines = append(lines, s) }

	if from == nil {
		append("当前档位快照读不出，无法逐项对比；确认换档将按目标档重建快照")
		from = &taskprofile.Definition{} // 用零值当基线，只列目标档的非默认项
		fromStance = db.StanceStandard
	}

	if normalizeStance(fromStance) != normalizeStance(toStance) {
		append(fmt.Sprintf("执行口径：%s → %s", stanceLabel(fromStance), stanceLabel(toStance)))
	}
	if from.LowSeverityGate != to.LowSeverityGate {
		append(fmt.Sprintf("低危闸：%s → %s", gateLabel(from.LowSeverityGate), gateLabel(to.LowSeverityGate)))
	}
	if from.Scope.OutOfScopeAction != to.Scope.OutOfScopeAction {
		append(fmt.Sprintf("范围外地址动作：%s → %s",
			outOfScopeLabel(from.Scope.OutOfScopeAction), outOfScopeLabel(to.Scope.OutOfScopeAction)))
	}
	if from.Scope.ExpansionAction != to.Scope.ExpansionAction {
		append(fmt.Sprintf("范围扩充动作：%s → %s",
			expansionLabel(from.Scope.ExpansionAction), expansionLabel(to.Scope.ExpansionAction)))
	}
	if from.Scope.LoadFailureAction != to.Scope.LoadFailureAction {
		append(fmt.Sprintf("读失败动作：%s → %s",
			loadFailureLabel(from.Scope.LoadFailureAction), loadFailureLabel(to.Scope.LoadFailureAction)))
	}
	if from.Rules.TargetDestructiveAction != to.Rules.TargetDestructiveAction {
		append(fmt.Sprintf("目标侧破坏动作：%s → %s",
			ruleActionLabel(from.Rules.TargetDestructiveAction), ruleActionLabel(to.Rules.TargetDestructiveAction)))
	}
	if from.Rules.EvidenceOnly != to.Rules.EvidenceOnly {
		append(fmt.Sprintf("只取证规则类：%s → %s", gateLabel(from.Rules.EvidenceOnly), gateLabel(to.Rules.EvidenceOnly)))
	}
	if from.Approval.AskTimeoutSeconds != to.Approval.AskTimeoutSeconds || from.Approval.AskTimeoutAction != to.Approval.AskTimeoutAction {
		append(fmt.Sprintf("审批超时：%s → %s",
			timeoutLabel(from.Approval.AskTimeoutSeconds, from.Approval.AskTimeoutAction),
			timeoutLabel(to.Approval.AskTimeoutSeconds, to.Approval.AskTimeoutAction)))
	}
	if from.Scope.RequireInitialScope != to.Scope.RequireInitialScope {
		append(fmt.Sprintf("初始范围要求：%s → %s", boolLabel(from.Scope.RequireInitialScope), boolLabel(to.Scope.RequireInitialScope)))
	}
	if line := disabledDiff("禁用工具", from.Tools.DisabledTools, to.Tools.DisabledTools); line != "" {
		append(line)
	}
	if line := disabledDiff("禁用技能", from.Tools.DisabledSkills, to.Tools.DisabledSkills); line != "" {
		append(line)
	}
	if line := disabledDiff("禁用 MCP", from.Tools.DisabledMCP, to.Tools.DisabledMCP); line != "" {
		append(line)
	}
	if from.Prompt.Variant != to.Prompt.Variant {
		append(fmt.Sprintf("提示词变体：%s → %s", variantLabel(from.Prompt.Variant), variantLabel(to.Prompt.Variant)))
	}
	if emptyToNone(from.Prompt.Tail) != emptyToNone(to.Prompt.Tail) {
		append(fmt.Sprintf("提示词尾：%s → %s", presenceLabel(from.Prompt.Tail), presenceLabel(to.Prompt.Tail)))
	}
	return lines
}

func stanceLabel(s string) string {
	if normalizeStance(s) == db.StanceNoRefusal {
		return "不拒答"
	}
	return "标准"
}

func gateLabel(v bool) string {
	if v {
		return "开"
	}
	return "关"
}

func boolLabel(v bool) string {
	if v {
		return "是"
	}
	return "否"
}

func outOfScopeLabel(v string) string {
	switch v {
	case "deny":
		return "拒绝"
	case "ask":
		return "请求审批"
	case "record":
		return "仅记录"
	default:
		return emptyDash(v)
	}
}

func expansionLabel(v string) string {
	switch v {
	case "record":
		return "仅记录"
	case "pending":
		return "待授权"
	default:
		return emptyDash(v)
	}
}

func loadFailureLabel(v string) string {
	switch v {
	case "allow":
		return "放行"
	case "deny":
		return "拒绝"
	default:
		return emptyDash(v)
	}
}

func ruleActionLabel(v string) string {
	switch v {
	case "":
		return "保持规则自身动作"
	case "allow":
		return "放行"
	case "ask":
		return "请求审批"
	case "deny":
		return "拒绝"
	default:
		return v
	}
}

func timeoutLabel(seconds int, action string) string {
	base := "不限"
	if seconds > 0 {
		base = fmt.Sprintf("%d 秒", seconds)
	}
	if strings.TrimSpace(action) != "" {
		base += fmt.Sprintf("（超时动作：%s）", ruleActionLabel(action))
	}
	return base
}

func variantLabel(v string) string {
	if strings.TrimSpace(v) == "" {
		return "无"
	}
	return v
}

func presenceLabel(v string) string {
	if strings.TrimSpace(v) == "" {
		return "无"
	}
	return "有"
}

func emptyToNone(v string) string { return strings.TrimSpace(v) }

func emptyDash(v string) string {
	if strings.TrimSpace(v) == "" {
		return "无"
	}
	return v
}

// disabledDiff 生成某张禁用表的增删差异行；无变化返回 ""。
func disabledDiff(label string, from, to []string) string {
	fromSet := make(map[string]bool, len(from))
	for _, v := range from {
		fromSet[v] = true
	}
	toSet := make(map[string]bool, len(to))
	for _, v := range to {
		toSet[v] = true
	}
	added := []string{}
	for _, v := range to {
		if !fromSet[v] {
			added = append(added, v)
		}
	}
	removed := []string{}
	for _, v := range from {
		if !toSet[v] {
			removed = append(removed, v)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return ""
	}
	parts := []string{}
	if len(added) > 0 {
		parts = append(parts, "新增 "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "移除 "+strings.Join(removed, ", "))
	}
	return label + "：" + strings.Join(parts, "；")
}
