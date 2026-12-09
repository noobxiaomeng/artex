package server

import (
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 工具子进程资源上限（K6）的六项设置。默认全关（toolguard_enabled=false）：
// 开启后所有新起的模型子进程受治，运行中的老任务不追溯——误杀 sqlmap / masscan / dev server
// 这类本来就吃内存的长命令代价太高，由运维显式打开。
//
// 每次 spawn 现读，改完不用重启（与 idle_stop_* / budget 同款）。
const (
	settingToolguardEnabled    = "toolguard_enabled"
	settingToolMemoryLimitMB   = "tool_memory_limit_mb"
	settingToolTimeoutSeconds  = "tool_timeout_seconds"
	settingToolWatchdogPollMS  = "tool_watchdog_poll_ms"
	settingToolWatchdogGraceMS = "tool_watchdog_grace_ms"
	settingToolBGMaxLifeSec    = "tool_bg_max_lifetime_seconds"
)

const (
	defaultToolMemoryLimitMB   = 2048
	maxToolMemoryLimitMB       = 65536
	defaultToolTimeoutSeconds  = 120
	minToolTimeoutSeconds      = 1
	maxToolTimeoutSeconds      = 600
	defaultToolWatchdogPollMS  = 200
	minToolWatchdogPollMS      = 50
	maxToolWatchdogPollMS      = 5000
	defaultToolWatchdogGraceMS = 1000
	maxToolWatchdogGraceMS     = 60000
	maxToolBGMaxLifeSeconds    = 86400
)

// toolguardSetting 是一份「读出来的原始值 + 是否在库里有行」。
type toolguardSetting struct {
	value string
	ok    bool
}

func readToolguardSettings(pg *db.DB) map[string]toolguardSetting {
	out := make(map[string]toolguardSetting, 6)
	for _, key := range []string{
		settingToolguardEnabled, settingToolMemoryLimitMB, settingToolTimeoutSeconds,
		settingToolWatchdogPollMS, settingToolWatchdogGraceMS, settingToolBGMaxLifeSec,
	} {
		v, ok, err := pg.GetSetting(key)
		if err != nil {
			ok = false
		}
		out[key] = toolguardSetting{value: v, ok: ok}
	}
	return out
}

// toolguardInt 读一个整型键：没行 / 不是整数 / 越界一律回落默认值。
func toolguardInt(raw map[string]toolguardSetting, key string, def, lo, hi int) int {
	s, ok := raw[key]
	if !ok || !s.ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(s.value))
	if err != nil {
		return def
	}
	return min(max(n, lo), hi)
}

// toolguardEnabled 读总开关。
func toolguardEnabled(pg *db.DB) bool {
	return pg.GetBool(settingToolguardEnabled, false)
}

// toolguardLimits 把六项设置读成 SDK 的 Limits（clamp 集中在这一处）。
// 关闭时返回零值——SDK 侧完全 no-op，行为与没有这个功能时一致。
func toolguardLimits(pg *db.DB) actool.Limits {
	if pg == nil || !toolguardEnabled(pg) {
		return actool.Limits{}
	}
	raw := readToolguardSettings(pg)
	memMB := toolguardInt(raw, settingToolMemoryLimitMB, defaultToolMemoryLimitMB, 0, maxToolMemoryLimitMB)
	pollMS := toolguardInt(raw, settingToolWatchdogPollMS, defaultToolWatchdogPollMS, minToolWatchdogPollMS, maxToolWatchdogPollMS)
	graceMS := toolguardInt(raw, settingToolWatchdogGraceMS, defaultToolWatchdogGraceMS, 0, maxToolWatchdogGraceMS)
	bgLife := toolguardInt(raw, settingToolBGMaxLifeSec, 0, 0, maxToolBGMaxLifeSeconds)
	timeoutSec := toolguardInt(raw, settingToolTimeoutSeconds, defaultToolTimeoutSeconds, minToolTimeoutSeconds, maxToolTimeoutSeconds)

	lim := actool.Limits{
		PollInterval:      time.Duration(pollMS) * time.Millisecond,
		Grace:             time.Duration(graceMS) * time.Millisecond,
		ForegroundTimeout: time.Duration(timeoutSec) * time.Second,
	}
	if memMB > 0 {
		lim.MemoryLimitBytes = int64(memMB) << 20
	}
	if bgLife > 0 {
		lim.MaxLifetime = time.Duration(bgLife) * time.Second
	}
	return lim
}

// toolguardPayload 是 GET /api/settings 里回显的六项（读不到就回显默认值）。
func toolguardPayload(pg *db.DB) map[string]any {
	raw := readToolguardSettings(pg)
	enabled := false
	if s, ok := raw[settingToolguardEnabled]; ok && s.ok {
		enabled = s.value == "true" || s.value == "1"
	}
	return map[string]any{
		settingToolguardEnabled:    enabled,
		settingToolMemoryLimitMB:   toolguardInt(raw, settingToolMemoryLimitMB, defaultToolMemoryLimitMB, 0, maxToolMemoryLimitMB),
		settingToolTimeoutSeconds:  toolguardInt(raw, settingToolTimeoutSeconds, defaultToolTimeoutSeconds, minToolTimeoutSeconds, maxToolTimeoutSeconds),
		settingToolWatchdogPollMS:  toolguardInt(raw, settingToolWatchdogPollMS, defaultToolWatchdogPollMS, minToolWatchdogPollMS, maxToolWatchdogPollMS),
		settingToolWatchdogGraceMS: toolguardInt(raw, settingToolWatchdogGraceMS, defaultToolWatchdogGraceMS, 0, maxToolWatchdogGraceMS),
		settingToolBGMaxLifeSec:    toolguardInt(raw, settingToolBGMaxLifeSec, 0, 0, maxToolBGMaxLifeSeconds),
	}
}

// toolguardRequest 是 PUT /api/settings 里与资源上限有关的字段（nil = 不改）。
type toolguardRequest struct {
	Enabled    *bool
	MemoryMB   *int
	TimeoutSec *int
	PollMS     *int
	GraceMS    *int
	BGMaxLifeS *int
}

// validateToolguard 先验完整份：有一项非法就返回错误，调用方整份不落库。
func validateToolguard(req toolguardRequest) (map[string]string, error) {
	out := map[string]string{}
	type intRule struct {
		key   string
		value *int
		lo    int
		hi    int
		msg   string
	}
	rules := []intRule{
		{settingToolMemoryLimitMB, req.MemoryMB, 0, maxToolMemoryLimitMB, "tool_memory_limit_mb 必须是 0（不启看门狗）到 65536 之间的整数"},
		{settingToolTimeoutSeconds, req.TimeoutSec, minToolTimeoutSeconds, maxToolTimeoutSeconds, "tool_timeout_seconds 必须是 1 到 600 之间的整数"},
		{settingToolWatchdogPollMS, req.PollMS, minToolWatchdogPollMS, maxToolWatchdogPollMS, "tool_watchdog_poll_ms 必须是 50 到 5000 之间的整数"},
		{settingToolWatchdogGraceMS, req.GraceMS, 0, maxToolWatchdogGraceMS, "tool_watchdog_grace_ms 必须是 0 到 60000 之间的整数"},
		{settingToolBGMaxLifeSec, req.BGMaxLifeS, 0, maxToolBGMaxLifeSeconds, "tool_bg_max_lifetime_seconds 必须是 0（不设墙钟）到 86400 之间的整数"},
	}
	for _, r := range rules {
		if r.value == nil {
			continue
		}
		if *r.value < r.lo || *r.value > r.hi {
			return nil, toolguardError(r.msg)
		}
		out[r.key] = strconv.Itoa(*r.value)
	}
	if req.Enabled != nil {
		out[settingToolguardEnabled] = strconv.FormatBool(*req.Enabled)
	}
	return out, nil
}

// toolguardError 是纯文本错误（写进 400 的 body）。
type toolguardError string

func (e toolguardError) Error() string { return string(e) }

// wireToolguard 把资源上限接进 agent / SDK（在 wireTools 里调）。
func wireToolguard(pg *db.DB) {
	agent.InstallResourceGuard(func() actool.Limits { return toolguardLimits(pg) })
}
