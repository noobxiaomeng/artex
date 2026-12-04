package agent

import (
	"testing"

	noa "github.com/Autumn-27/norma/noa"
)

// enableNoa 给 noa 的定制阈值必须自洽。SDK 的 ValidateConfig 只告警不报错，上下限打架时没人会发现：
// 线上日志里就每个会话刷一条「Nudge.MinContextLimitPct (0.45) must not exceed MaxContextLimitPct (0.4)」。
func TestNoaConfigIsSelfConsistent(t *testing.T) {
	cfg := noaConfig(200_000)
	if cfg == nil {
		t.Fatal("上下文窗口已知时应当给出定制配置")
	}
	if warnings := noa.ValidateConfig(*cfg); len(warnings) != 0 {
		t.Fatalf("定制配置不该有告警：%v", warnings)
	}
	low, high := cfg.Nudge.MinContextLimitPct, cfg.Nudge.MaxContextLimitPct
	if low != 0.4 || high != 0.4 {
		t.Fatalf("压力带下沿与用量下限都应是 0.4，实际 min=%g max=%g", low, high)
	}
	if cfg.Nudge.EmergencyThresholdPct != 0.6 || cfg.Truncate.Threshold != 0.9 {
		t.Fatalf("其余阈值不该变：emergency=%g truncate=%g", cfg.Nudge.EmergencyThresholdPct, cfg.Truncate.Threshold)
	}
}

// 窗口未知时不定制，交给 SDK 缺省。
func TestNoaConfigLeavesUnknownWindowToSDK(t *testing.T) {
	if cfg := noaConfig(0); cfg != nil {
		t.Fatalf("窗口未知时不该定制，实际 %+v", cfg)
	}
}
