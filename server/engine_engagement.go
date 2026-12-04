package server

import (
	"encoding/json"
	"log"
	"slices"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/engagement"
)

// 绑了 SRC 作战模式的任务在领取意图时的两条规则（其余任务走 claimNext 的老路，行为不变）：
//
//   - 分诊先行：有分诊意图在跑，这个任务的 worker 先不领别的活；窗口里还有待领的分诊意图时先领它。
//     先对全清单做低频只读分诊、再按优先级验证，这个顺序靠它落地。
//   - 同 URL 去重：一条意图覆盖的地址（summary 里写的；没写就取它锚定的资产）与在跑的意图重叠时不领。
//     不同地址照常并行，同一个地址同一时刻只有一个 worker。
//
// 「读在跑意图 → 比对 → 领取」在每任务一把锁（Task.claimMu）里做：两个 worker 不能同时看到
// 「这个地址没人在跑」然后各自领一条。锁只管本任务的 worker，不同任务之间不串行。

// claimNextSRC 给绑了 SRC 作战模式的任务领下一条意图；没有可领的返回 nil。
func (e *Engine) claimNextSRC(t *Task, slot WorkerSlot) *db.Node {
	fr, _ := t.Store.FrontierForAgent(20, slot.AgentKey)

	t.claimMu.Lock()
	defer t.claimMu.Unlock()
	running, err := t.Store.RunningIntents()
	if err != nil {
		// 不知道谁在跑就没法去重：照老路领，不把任务卡死。
		log.Printf("[engine] task %s 读取在跑意图失败，这一轮不做 SRC 去重: %v", t.ID, err)
		return claimFirstOpen(t, fr, slot)
	}
	active := map[string]bool{}
	for _, r := range running {
		summary, _ := intentTarget(r)
		if engagement.TriageIntent(summary) {
			// 分诊在跑：先让它做透，不抢验证类意图，也不重复领另一个分诊意图。
			return nil
		}
		for _, key := range e.intentURLKeys(t, r) {
			active[key] = true
		}
	}

	// 分诊先行：窗口里有待领的分诊意图就先领它。
	for _, in := range fr {
		if summary, _ := intentTarget(in); engagement.TriageIntent(summary) {
			if claimed := claimFirstOpen(t, []*db.Node{in}, slot); claimed != nil {
				return claimed
			}
		}
	}
	for _, in := range fr {
		if summary, _ := intentTarget(in); engagement.TriageIntent(summary) {
			continue
		}
		keys := e.intentURLKeys(t, in)
		if slices.ContainsFunc(keys, func(key string) bool { return active[key] }) {
			continue
		}
		if claimed := claimFirstOpen(t, []*db.Node{in}, slot); claimed != nil {
			for _, key := range keys {
				active[key] = true
			}
			return claimed
		}
	}
	return nil
}

// claimFirstOpen 按顺序试领，领到第一条就返回；都没领到（被别的 worker 先领走、路由不符）返回 nil。
func claimFirstOpen(t *Task, candidates []*db.Node, slot WorkerSlot) *db.Node {
	for _, in := range candidates {
		if ok, _ := t.Store.ClaimIntentForAgent(in.ID, slot.Name, slot.AgentKey); ok {
			return in
		}
	}
	return nil
}

// intentURLKeys 是一条意图覆盖的地址键：先看 summary 里写的完整地址；没写就取它锚定的资产
// （服务地址 / 域名 / IP）。两者都没有时返回空——这类意图不参与去重，照常领取。
func (e *Engine) intentURLKeys(t *Task, in *db.Node) []string {
	summary, assetIDs := intentTarget(in)
	keys := engagement.SummaryURLKeys(summary)
	if len(keys) > 0 || len(assetIDs) == 0 || e.m == nil || e.m.Assets() == nil {
		return keys
	}
	assets, err := e.m.Assets().GetByIDs(assetIDs)
	if err != nil {
		return keys
	}
	for _, a := range assets {
		if key := engagement.URLKey(anchorURL(a)); key != "" && !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

// anchorURL 把一个资产还原成可比对的地址：服务地址优先，其次域名、主域名、IP（后三者没有协议，
// 统一按 http 算——只是同一套规则内部自洽，不代表它真的是 http）。
func anchorURL(a *db.Asset) string {
	switch {
	case a.URL != "":
		return a.URL
	case a.Domain != "":
		return "http://" + a.Domain + "/"
	case a.RootDomain != "":
		return "http://" + a.RootDomain + "/"
	case a.IP != "":
		return "http://" + a.IP + "/"
	}
	return ""
}

// intentTarget 取一条意图的 summary 与它锚定的资产编号（编号可以是数字，也可以是数字字符串）。
func intentTarget(in *db.Node) (summary string, assetIDs []int64) {
	if in == nil || len(in.Payload) == 0 {
		return "", nil
	}
	var payload struct {
		Summary  string            `json:"summary"`
		AssetIDs []json.RawMessage `json:"asset_ids"`
	}
	if json.Unmarshal(in.Payload, &payload) != nil {
		return "", nil
	}
	for _, raw := range payload.AssetIDs {
		var id int64
		if json.Unmarshal(raw, &id) == nil && id > 0 {
			assetIDs = append(assetIDs, id)
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) == nil {
			if id, err := strconv.ParseInt(text, 10, 64); err == nil && id > 0 {
				assetIDs = append(assetIDs, id)
			}
		}
	}
	return payload.Summary, assetIDs
}
