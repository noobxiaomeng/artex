package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
)

// v12 只处理 Monitor 的存量拦截清单：新装由 defaultEnabledTools 提供；已保存清单的老库
// 从没获得过是否排除 Monitor 的选择，因此首次启动补录一次，之后尊重管理员移除。
func (d *DB) seedDefaultInterceptRulesV12() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v12: %w", err)
	}
	defer tx.Rollback()
	const key = "intercept_default_rules_v12"
	var state string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults v12 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	const scopeKey = "intercept_enabled_tools"
	var value string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1 FOR UPDATE`, scopeKey).Scan(&value)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read %s: %w", scopeKey, err)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		var names []string
		if err := json.Unmarshal([]byte(value), &names); err != nil {
			// 与 v6 一致：坏值不在迁移里擅自重写；运行期回退到含 Monitor 的默认清单。
			log.Printf("[intercept] %s 的值不是 JSON 数组，补录 Monitor 跳过: %v", scopeKey, err)
		} else if !slices.Contains(names, "Monitor") {
			merged, err := json.Marshal(append(names, "Monitor"))
			if err != nil {
				return fmt.Errorf("marshal %s: %w", scopeKey, err)
			}
			if _, err := tx.Exec(`UPDATE settings SET value=$2, updated_at=now() WHERE key=$1`, scopeKey, string(merged)); err != nil {
				return fmt.Errorf("top up %s: %w", scopeKey, err)
			}
		}
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, key); err != nil {
		return fmt.Errorf("mark intercept defaults v12: %w", err)
	}
	return tx.Commit()
}
