package server

import (
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 证据逐字回验的档位（路线阶段 4.1）：off / warn / block，判定与附注见 agent/evidence_verify.go。
const settingEvidenceVerify = "evidence_verify"

// EvidenceVerify 读证据回验档位。
func (m *Manager) EvidenceVerify() agent.EvidenceVerifyMode {
	if m == nil {
		return agent.EvidenceVerifyWarn
	}
	return evidenceVerifyMode(m.pg)
}

// evidenceVerifyMode 读库里的证据回验档位。没设过、读不出来或值不认识，都回落 warn：宁可
// 提示，不因设置读不到就把上报打回。
func evidenceVerifyMode(pg *db.DB) agent.EvidenceVerifyMode {
	if pg == nil {
		return agent.EvidenceVerifyWarn
	}
	v, ok, err := pg.GetSetting(settingEvidenceVerify)
	if err != nil || !ok {
		return agent.EvidenceVerifyWarn
	}
	return agent.EvidenceVerifyModeFromString(v)
}
