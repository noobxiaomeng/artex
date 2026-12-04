package agent

import (
	"log"
	"path/filepath"

	"github.com/Autumn-27/norma/agentcore"
	noa "github.com/Autumn-27/norma/noa"
	"github.com/Autumn-27/norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa 是 norma v0.4.0 引入的「模型驱动上下文压缩」机制,作为平台实验功能由用户在
// 系统设置中开关。它与内置 compaction 互斥:noaadapter.Enable 是唯一入口,一次挂上
// 上下文接管器(Compactor)、Compress 工具与三段常驻提示词,不调用 Enable 即为关闭
// (内置 compaction 照常工作)。开关由每个 agent 注入的 noaEnabledFn 解析,每 run 读
// 一次,故切换只影响之后启动的 run,无需重建 agent。

// enableNoa 在解析器报告开启时把 noa 接入 opts。archiveRoot 是压缩原文的持久化基目录
// (取全局 workDir,各 agent 统一落在 <workDir>/noa 下,不随任务/意图目录分散),sessionID
// 命名其下的归档子目录(全局唯一,故同一基目录内不冲突)。
//
// noa 是实验功能:接入失败不得中断真实任务。发生错误时经 onWarn 上报并回退内置压缩。
// 启用成功时清掉 opts.Compaction,避免 agentcore 因「两个上下文管理器同时设置」告警。
//
// contextLimit 是当前 profile 的真实上下文窗口（tokens，0 = 未知用 SDK 默认 200K）。
// 窗口与阈值一起定制，见 noaConfig。
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, contextLimit int, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	o := noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
		Config:         noaConfig(contextLimit),
	}
	if err := noaadapter.Enable(opts, o); err != nil {
		if onWarn != nil {
			onWarn("noa 压缩启用失败,回退内置压缩:" + err.Error())
		}
		return
	}
	// Compactor 覆盖 Compaction,但两者并存时 agentcore 每次会告警;明确清掉。
	opts.Compaction = nil
}

// noaPressurePct 是压力带的下沿，也是 SDK 里「用量下限」那一档（按块数触发的二 / 三档合并、
// 「初见即压缩」都要用量不低于它才肯动手）。
const noaPressurePct = 0.4

// noaConfig 按真实上下文窗口给出平台的定制阈值；窗口未知（<= 0）时返回 nil，交给 SDK 缺省。
//
// SDK 默认压力带 0.75/0.95 会让上下文涨到窗口 75% 才开始压缩（200K 窗口即 150K+，长任务
// 稳态膨胀、每意图输入超高）；这里按 0.4/0.6 运行——40% 起温和压缩、60% 紧急，把工作点
// 钉在窗口中低段。机械截断保留 0.9，略低于 SDK 默认，作为紧急带失守的最后防线。
//
// 用量下限跟着压力带下沿一起定：SDK 缺省的用量下限（0.45）比这里改过的下沿（0.4）还高，
// ValidateConfig 每个会话都会告警（2026-12-02 线上日志里累计 4875 条）。两个值相等意味着
// 用量没到 40% 时不催——SDK 那两条「不到压力带也合并」的路（按块数触发、初见即压缩）
// 实际上不会走到，平台的口径就是 40% 起才压缩。
func noaConfig(contextLimit int) *noa.Config {
	if contextLimit <= 0 {
		return nil
	}
	cfg := noa.DefaultConfig(contextLimit)
	cfg.Nudge.MinContextLimitPct = noaPressurePct
	cfg.Nudge.MaxContextLimitPct = noaPressurePct
	cfg.Nudge.EmergencyThresholdPct = 0.6
	cfg.Truncate.Threshold = 0.9
	return &cfg
}
