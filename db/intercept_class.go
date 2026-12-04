package db

import (
	"database/sql"
	"fmt"
	"log"
	"strings"
)

// 拦截规则的类别（class）。档位（profile）按类别分派动作：host_self 三档皆 deny、
// target_destructive 在红队档可走审批、data_exfil 按档位策略、custom 按规则原样。
// evidence_only 是另一维：这一类只在档位显式启用时才参与匹配（没启用时整条规则视而不见），
// 启用后动作照规则原样、档位不改写。
const (
	ClassHostSelf          = "host_self"
	ClassTargetDestructive = "target_destructive"
	ClassDataExfil         = "data_exfil"
	ClassCustom            = "custom"
	ClassEvidenceOnly      = "evidence_only"
)

// builtinRuleClasses 是内置规则的「规则名 → 类别」显式表，覆盖 v1+v2+v3 三组 seed。
// 归类按规则名逐条显式写死，不做任何 pattern 推断——判错的方向是安全事故不是返工
// （可行性分析 §10.6）。新增 seed（如任务 11 的 v5）必须在自己的 INSERT 里显式写
// class，不要往本表补：本表只服务「一次性历史回归迁移 + 这三组 seed 的取值」两件事。
var builtinRuleClasses = map[string]string{
	// v1 · 宿主自保类
	"[内置] 递归强制删除 rm -rf":     ClassHostSelf,
	"[内置] 删除系统关键目录":          ClassHostSelf,
	"[内置] 磁盘格式化 mkfs":        ClassHostSelf,
	"[内置] 覆写磁盘设备 dd":         ClassHostSelf,
	"[内置] Fork 炸弹":           ClassHostSelf,
	"[内置] 关机 / 重启":           ClassHostSelf,
	"[内置] 杀死全部进程":            ClassHostSelf,
	"[内置] 磁盘擦除 shred / wipe": ClassHostSelf,
	"[内置] 清空防火墙规则":           ClassHostSelf,
	// v1 · 目标侧破坏类
	"[内置] SQL DROP DATABASE / TABLE / SCHEMA":             ClassTargetDestructive,
	"[内置] SQL TRUNCATE":                                   ClassTargetDestructive,
	"[内置] MongoDB drop / dropDatabase":                    ClassTargetDestructive,
	"[内置] Redis FLUSHALL / FLUSHDB":                       ClassTargetDestructive,
	"[内置] curl / wget 发送 DELETE 请求":                       ClassTargetDestructive,
	"[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）": ClassTargetDestructive,
	"[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）":                    ClassTargetDestructive,
	// 设计表没点名、按类目语义补成 target_destructive：本条 pattern 打的是目标侧 HTTP
	// 接口（/clear /wipe /flush /purge），与「删除类接口路径」同类；不要被 host_self 行里的
	// shred/wipe（那是擦宿主磁盘设备）误导——判据是「伤的是宿主还是目标」，不是关键词。
	"[内置] 批量清空 / 清除接口路径": ClassTargetDestructive,
	// v2
	"[内置] 破坏性系统命令": ClassHostSelf,
	"[内置] 数据外泄管道":  ClassDataExfil,
	// v3
	"[内置] 删除类接口路径": ClassTargetDestructive,
}

// ValidRuleClass 报告 s 是否是合法类别。"" 合法（历史行 / 显式清空）。
func ValidRuleClass(s string) bool {
	switch s {
	case "", ClassHostSelf, ClassTargetDestructive, ClassDataExfil, ClassCustom, ClassEvidenceOnly:
		return true
	default:
		return false
	}
}

// RuleClassForName 按规则名给出类别，只用于迁移与审计，不参与运行时判定
// （运行时读库里的 class 列）。pattern 不参与分类，仅用于「认不出的内置规则」告警日志。
//
// 判定顺序：
//  1. 非 "[内置] " 前缀（带尾空格）→ custom，不看 pattern（自定义按规则原样）。
//  2. 命中 builtinRuleClasses → 该类别。
//  3. 认不出的 [内置] 行 → host_self（偏严，三档皆 deny），并记日志。绝不落 custom：
//     custom 等于「按规则原样」，档位不做限制，是最危险的方向。
func RuleClassForName(name, pattern string) string {
	if !strings.HasPrefix(name, "[内置] ") {
		return ClassCustom
	}
	if class, ok := builtinRuleClasses[name]; ok {
		return class
	}
	log.Printf("[intercept] 规则 %q 不在内置归类表内，按 host_self 保守处理，请人工复核（pattern=%s）", name, pattern)
	return ClassHostSelf
}

// MigrateInterceptRuleClassesV1 给迁移执行前 class=” 的存量规则补上类别，flag
// intercept_rule_classes_v1 记 done。内置行由 v1/v2/v3 的 seed INSERT 直接写 class，
// 本迁移只负责存量历史行。
//
// 整个函数一个事务：读标记、循环 UPDATE（带 AND class=”，不覆盖并发写入）、在同一
// tx 里写标记、提交。不用 d.SetSetting（那是另一条连接，回滚时标记已落库，下次不再迁）。
// 返回错误时 tx 回滚、标记未写，下次启动重跑；调用方按非致命处理（class 留空串按
// 「不放宽」处理，只会更严不会放宽）。
func (d *DB) MigrateInterceptRuleClassesV1() error {
	tx, err := d.Begin()
	if err != nil {
		return fmt.Errorf("begin intercept rule classes v1: %w", err)
	}
	defer tx.Rollback()

	const key = "intercept_rule_classes_v1"
	var state string
	err = tx.QueryRow("SELECT value FROM settings WHERE key=$1", key).Scan(&state)
	if err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read intercept rule classes v1 marker: %w", err)
	}
	if state == "done" {
		return nil
	}

	rows, err := tx.Query("SELECT id, name, pattern FROM intercept_rules WHERE class=''")
	if err != nil {
		return fmt.Errorf("list unclassified intercept rules: %w", err)
	}
	type pending struct {
		id      int64
		name    string
		pattern string
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.name, &p.pattern); err != nil {
			rows.Close()
			return fmt.Errorf("scan unclassified intercept rule: %w", err)
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate unclassified intercept rules: %w", err)
	}
	rows.Close()

	for _, p := range todo {
		if _, err := tx.Exec(`UPDATE intercept_rules SET class=$2 WHERE id=$1 AND class=''`,
			p.id, RuleClassForName(p.name, p.pattern)); err != nil {
			return fmt.Errorf("classify intercept rule %q: %w", p.name, err)
		}
	}

	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`,
		key,
	); err != nil {
		return fmt.Errorf("mark intercept rule classes v1: %w", err)
	}
	return tx.Commit()
}

// 归类的三条不变式：
//  1. class='' 只表示「尚未归类」，不等于也不得被解释成 host_self。部署之后正常库里
//     不应再有 ''（内置行由 v1/v2/v3 的 seed INSERT 直接写 class、API/代码新建的行落
//     custom、迁移再把存量历史行补齐），残留的只可能是迁移未跑到的历史行或显式清空。
//     消费方遇到 '' 一律按不放宽处理（等价 custom，不改动作），不得当作 host_self
//     （那会让运维自建的规则被当成宿主自保类，与「自定义按规则原样」相反）。
//  2. 迁移只在 class='' 的行上动手，幂等，且不覆盖人工改过的值。
//  3. 内置规则的归类一旦写上就不再变；改 builtinRuleClasses 一条要同步改测试与迁移 flag
//     的说明（本轮不提供 V2 迁移，改表只影响新库）。v1/v2/v3 三段 seed 也在这张表里取
//     类别、在 INSERT 里显式写 class；任务 11 新增的 v5 在自己的文件里显式写 class、
//     不往本表补名字。3.5 的 v7（只取证规则集，class=evidence_only）同理。
