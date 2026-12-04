package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// 本文件的 v11 升级「破坏 ARTEX 自身数据库与数据目录」的 pattern：2026-12-03 傍晚用线上规则表实测，Windows 原生命令
// 删数据目录、不带 rm 字样的删除、delete from / update … set / alter table 这几类写法正则根本不认
// （reports/ARTEX-宿主自保规则缺口实测_2026-12-03.md）。做法同 v4：只换「库里还是内置原样」的那一行，管理员
// 改过的不动；只换不插，被删掉的规则不复活。判定逻辑的修正（命令文本按工具名取字段、解释器段首、脚本正文）
// 在 intercept/profile_policy.go，不靠这个升级。

// seedDefaultInterceptRulesV11 把库里还是 v5 原样的那一行换成现在的 ArtexSelfPattern，标记 intercept_default_rules_v11。
// 更新与标记同提交：中途失败回滚、标记未写，下次启动重试。
func (d *DB) seedDefaultInterceptRulesV11() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v11: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v11"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read intercept defaults v11 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	if _, err := tx.Exec(
		updateDefaultInterceptPatternSQL,
		ArtexSelfPattern,
		ArtexSelfRuleName,
		legacyArtexSelfPatternV5,
	); err != nil {
		return fmt.Errorf("update intercept default %q: %w", ArtexSelfRuleName, err)
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v11: %w", err)
	}
	return tx.Commit()
}
