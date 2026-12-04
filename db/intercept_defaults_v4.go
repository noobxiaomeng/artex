package db

import (
	"database/sql"
	"fmt"
)

// Keep legacy patterns verbatim: V4 replaces only unchanged defaults. Rule
// enablement, action, priority, message, and timeout settings remain user-owned.
const (
	legacyCriticalDirectoryPattern = `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`
	legacyDiskWritePattern         = `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`
	legacyShutdownCommandPattern   = `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`
	legacyDestructiveSystemPattern = `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`

	// A slash alone means the root only when followed by an argument boundary.
	// Critical directory names also require a boundary, so /etcetera and /tmp
	// are not treated as /etc or /. Optional escaped quotes preserve the raw
	// tool_input JSON contract used by the interceptor.
	criticalDirectoryPattern = `\brm\b[^"'\n]{0,60}["'\s](?:/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:/|\\?["']|\s|;|$)|/(?:\\?["']|\s|;|$))`
	diskWritePattern         = `\bdd\b[^|\n]{0,100}\bof=\s*(?:\\?["'])?/dev/[a-zA-Z]`

	// Restrict shutdown words to command-token boundaries instead of URL/path
	// segments. This remains a text rule, not a shell or business-effect oracle.
	shutdownCommandBody      = `(?:^|[\s;&|("'\x60])(?:/(?:usr/)?s?bin/)?(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`
	shutdownCommandPattern   = shutdownCommandBody
	destructiveSystemPattern = `(?i)(?:\brm\s+-rf\s+/|\bmkfs\b|` +
		diskWritePattern + `|:\(\)\s*\{|` + shutdownCommandBody + `|>\s*/dev/sd)`

	updateDefaultInterceptPatternSQL = `UPDATE intercept_rules SET pattern=$1
WHERE name=$2 AND pattern=$3 AND match_target='tool_input' AND match_type='regex'`
)

type defaultInterceptPatternUpdate struct {
	name     string
	previous string
	current  string
}

var defaultInterceptPatternUpdates = []defaultInterceptPatternUpdate{
	{
		name:     "[内置] 删除系统关键目录",
		previous: legacyCriticalDirectoryPattern,
		current:  criticalDirectoryPattern,
	},
	{
		name:     "[内置] 覆写磁盘设备 dd",
		previous: legacyDiskWritePattern,
		current:  diskWritePattern,
	},
	{
		name:     "[内置] 关机 / 重启",
		previous: legacyShutdownCommandPattern,
		current:  shutdownCommandPattern,
	},
	{
		name:     "[内置] 破坏性系统命令",
		previous: legacyDestructiveSystemPattern,
		current:  destructiveSystemPattern,
	},
}

// seedDefaultInterceptRulesV4 corrects overly broad legacy patterns without
// resurrecting deleted rules or replacing customized patterns. Updates and the
// one-time marker commit together so interrupted startup can safely retry.
func (d *DB) seedDefaultInterceptRulesV4() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept defaults v4: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_default_rules_v4"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read intercept defaults v4 marker: %w", err)
	}
	if state == "done" {
		return nil
	}
	for _, update := range defaultInterceptPatternUpdates {
		if _, err := tx.Exec(
			updateDefaultInterceptPatternSQL,
			update.current,
			update.name,
			update.previous,
		); err != nil {
			return fmt.Errorf("update intercept default %q: %w", update.name, err)
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept defaults v4: %w", err)
	}
	return tx.Commit()
}
