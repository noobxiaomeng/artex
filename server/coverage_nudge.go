package server

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 覆盖缺口提醒（终审后调整 ⑳）：态势里虽然有 top_gaps，但靠规划者自己看，缺口常常一直排不上。
// 一轮规划结束（没出错、也没判目标达成）后，引擎从缺口排名里挑一个最近没催过的格子，点名交给
// 下一轮：意图已排空就立刻唤醒规划者、不等心跳；还有意图在跑时只把提醒排进触发列表——下一轮
// 本来就会来，不为一条提醒多买一轮规划。没有单独的开关，随任务的资产覆盖度开关。
// 花费上界：一个任务一天最多催「格子数 × 4」次（每格 6 小时一次），两次之间至少隔 10 分钟；
// 意图在跑时只排队、不额外唤醒。
// 记录只在内存里，任务删除时清；暂停、到点收尾不清——节流按墙钟算，长时间暂停后自然过期，
// 短暂停后接着按原来的节奏走。
const (
	coverageNudgeCellThrottle = 6 * time.Hour    // 同一个（资产类型 × 维度）多久催一次
	coverageNudgePacing       = 10 * time.Minute // 一个任务两次提醒之间的最短间隔（= 默认心跳间隔）
	coverageNudgeMinIntents   = 5                // 意图太少（刚开局）先不谈缺口
	coverageNudgeMinUntested  = 2                // 只剩一个资产没测的格子不值得单独催
)

// coverageNudgeState 是一个任务的提醒记录（只在本进程内有效）。
type coverageNudgeState struct {
	mu    sync.Mutex
	last  time.Time            // 上一次提醒的时刻（不管哪一格）
	cells map[string]time.Time // 资产类型 × 维度 → 上一次提醒这一格的时刻
}

func coverageCellKey(assetType, dimension string) string { return assetType + "\x00" + dimension }

func (e *Engine) coverageNudgeStateFor(taskID string) *coverageNudgeState {
	v, _ := e.coverageNudges.LoadOrStore(taskID, new(coverageNudgeState))
	return v.(*coverageNudgeState)
}

// coverageNudgeMessage 是规划者读到的提醒正文：哪一格、几个资产没测、长什么样、该做什么。
func coverageNudgeMessage(gap *agent.CoverageGap) string {
	samples := strings.Join(gap.Samples, "、")
	if samples == "" {
		samples = "样本用 list_untested_assets 取"
	}
	return fmt.Sprintf("覆盖缺口提醒：%s 类资产有 %d 个还没测过【%s】（如 %s）。本轮请优先对它派 1 条意图，"+
		"summary 写清目标、工具与判据；如果这一类对当前目标不适用，本轮结尾说明原因即可，之后 %d 小时内不再提醒这一格。",
		gap.AssetType, gap.Untested, gap.Label, samples, int(coverageNudgeCellThrottle/time.Hour))
}

// nudgeCoverageGaps 在一轮规划结束后调用：挑一个该催的缺口，把提醒排给下一轮，返回催的是哪一格
// （没什么可催时 nil）。now 由调用方给，用例里才能拨表。
func (e *Engine) nudgeCoverageGaps(t *Task, now time.Time) *agent.CoverageGap {
	if t == nil || t.Store == nil || e.m == nil || e.m.assets == nil {
		return nil
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return nil
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || !e.m.assets.CoverageEnabled(taskID) {
		return nil
	}
	// 到点的任务在做最后的收尾，不该再被催着开新方向。
	if deadline := e.taskDeadline(t); deadline > 0 && now.Unix() >= deadline {
		return nil
	}
	st := e.coverageNudgeStateFor(t.ID)
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.last.IsZero() && now.Sub(st.last) < coverageNudgePacing {
		return nil
	}
	intents, err := t.Store.ListByKind(db.KindIntent, coverageNudgeMinIntents)
	if err != nil || len(intents) < coverageNudgeMinIntents {
		return nil
	}
	m := agent.CoverageMatrixForTask(e.m.assets, t.Store, taskID)
	if m == nil {
		return nil
	}
	for i := range m.TopGaps {
		gap := &m.TopGaps[i]
		if gap.Untested < coverageNudgeMinUntested || gap.Dimension == "" || gap.Dimension == agent.DimOther {
			continue
		}
		key := coverageCellKey(gap.AssetType, gap.Dimension)
		if at, ok := st.cells[key]; ok && now.Sub(at) < coverageNudgeCellThrottle {
			continue
		}
		// 读不到有没有活在跑就当有：少唤醒一次不会多花一轮规划，反过来会。
		active, err := t.Store.HasActiveIntent()
		if err != nil {
			active = true
		}
		t.NotifyCoverageGap(coverageNudgeMessage(gap), !active)
		if st.cells == nil {
			st.cells = map[string]time.Time{}
		}
		st.cells[key] = now
		st.last = now
		log.Printf("[coverage] task %s 缺口提醒：%s×%s 未测 %d（%s）", t.ID, gap.AssetType, gap.Dimension, gap.Untested,
			map[bool]string{true: "已唤醒规划者", false: "已排给下一轮"}[!active])
		return gap
	}
	return nil
}
