package server

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type profileLookup func(id int64) (*db.LLMProfile, error)

var errProxyPlaceholderMismatch = errors.New("代理地址带打码占位符（***）且与已保存的配置不一致：请重新输入完整的代理地址（用户名或密码不能含连续三个星号）")

// unmaskProxyInput maps an editable proxy field back to its real value. The UI
// echoes masked userinfo, so an unchanged placeholder restores the stored
// credential. Any other value still holding the placeholder is ambiguous: it is
// refused rather than silently kept as the old proxy or dropped to a direct
// connection. The cost is that a proxy whose userinfo (user or password) really
// contains "***" cannot be saved through these endpoints.
func unmaskProxyInput(raw, stored string) (string, error) {
	proxy := strings.TrimSpace(raw)
	if !strings.Contains(proxy, "***") {
		return proxy, nil
	}
	if proxy != maskSecrets(strings.TrimSpace(stored)) {
		return "", errProxyPlaceholderMismatch
	}
	return stored, nil
}

// resolveProfileProxyInput resolves an editable proxy field against the stored
// profile. The UI receives masked userinfo, so an unchanged masked value must
// never replace the real credential or reach the dialer as literal asterisks.
// A blank field is a dial-time fallback; saving an existing profile handles it
// separately so an administrator can still explicitly clear the proxy.
func resolveProfileProxyInput(raw string, profileID *int64, lookup profileLookup) (string, error) {
	if profileID == nil {
		return unmaskProxyInput(raw, "")
	}
	if proxy := strings.TrimSpace(raw); proxy != "" && !strings.Contains(proxy, "***") {
		return proxy, nil
	}
	if lookup == nil {
		return "", fmt.Errorf("LLM profile 数据源不可用")
	}
	profile, err := lookup(*profileID)
	if err != nil {
		return "", fmt.Errorf("读取 LLM profile 代理配置: %w", err)
	}
	if profile == nil {
		return "", fmt.Errorf("LLM profile 不存在，无法还原代理配置")
	}
	if strings.TrimSpace(raw) == "" {
		return profile.Proxy, nil
	}
	return unmaskProxyInput(raw, profile.Proxy)
}

func (s *Server) resolveProfileProxy(raw string, profileID *int64) (string, error) {
	var lookup profileLookup
	if s != nil && s.m != nil && s.m.pg != nil {
		lookup = s.m.pg.ProfileByID
	}
	return resolveProfileProxyInput(raw, profileID, lookup)
}

func (s *Server) resolveProfileProxyForSave(raw string, profileID int64) (string, error) {
	if !strings.Contains(raw, "***") {
		return strings.TrimSpace(raw), nil
	}
	return s.resolveProfileProxy(raw, &profileID)
}
