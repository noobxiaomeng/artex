package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/taskprofile"
)

// 执行口径（stance）的合法值。空值归一为 standard。
const (
	StanceStandard  = "standard"
	StanceNoRefusal = "no_refusal"
)

// TaskProfileSnapshotSchema 是 tasks.profile_snapshot 信封的版本号，与
// taskprofile.SnapshotSchema 保持一致（信封由 taskprofile 产出，这里只做校验口径）。
const TaskProfileSnapshotSchema = taskprofile.SnapshotSchema

// taskProfilesMigrationFlag 是旧任务迁移的一次性开关。
const taskProfilesMigrationFlag = "task_profiles_v1"

// ErrTaskProfileSnapshotMissing 表示任务挂了档位但快照缺失/不可解析。此时不允许回退到
// 通用档：迁移期会把无法回填的行降级成「未挂档位」（profile 置空），所以遇到这个错误
// 只可能是快照被外部破坏，必须拒绝启动而不是静默换档。
var ErrTaskProfileSnapshotMissing = errors.New("任务档位快照缺失或不可解析")

// TaskProfileSnapshot 是 tasks.profile_snapshot 解密后的形状。
type TaskProfileSnapshot struct {
	Schema     int
	Key        string
	Version    string
	Definition *taskprofile.Definition
}

// TaskProfile 是任务当前档位的读模型。Version/Definition 是快照解析派生值，
// Key=="" 的老任务两者为零值。
type TaskProfile struct {
	Key           string
	Stance        string
	Snapshot      json.RawMessage
	ScopeFrozenAt *time.Time
	Version       string
	Definition    *taskprofile.Definition
}

// NormalizeTaskProfile 归一入参档位与执行口径。profile 非空时按内嵌目录校验；为空时按
// legacyMode 归一（"src"→src，standard/空/其它→general，不报错），让只传 mode 的旧调用
// 继续落在具体档位上。stance 空→standard，非空只接受 standard/no_refusal。
func NormalizeTaskProfile(profile, stance, legacyMode string) (key string, stanceOut string, err error) {
	key = strings.TrimSpace(profile)
	stanceOut = strings.TrimSpace(stance)
	if stanceOut == "" {
		stanceOut = StanceStandard
	}
	if stanceOut != StanceStandard && stanceOut != StanceNoRefusal {
		return "", "", fmt.Errorf("执行口径 %q 无效，可用值: %s, %s", stanceOut, StanceStandard, StanceNoRefusal)
	}
	if key == "" {
		if strings.TrimSpace(legacyMode) == "src" {
			key = "src"
		} else {
			key = taskprofile.DefaultKey
		}
		return key, stanceOut, nil
	}
	if _, err := taskprofile.Load(key); err != nil {
		return "", "", fmt.Errorf("任务档位 %q 无效: %w", key, err)
	}
	return key, stanceOut, nil
}

// ModeForTaskProfile 返回档位对应的 mode 镜像：src→src，其余→standard。
// 这是 tasks.mode 列的唯一派生口径（写入点只有创建任务与 setTaskProfileTx）。
func ModeForTaskProfile(key string) string {
	if key == "src" {
		return "src"
	}
	return "standard"
}

// MarshalProfileSnapshot 按 taskprofile 的信封形状序列化定义。不自己拼 JSON：信封里
// 顶层 version 是唯一取版本号的位置，直接 json.Marshal(Definition) 会让 version 读空。
func MarshalProfileSnapshot(def *taskprofile.Definition) (json.RawMessage, error) {
	if def == nil {
		return nil, fmt.Errorf("%w: 档位定义为 nil", ErrTaskProfileSnapshotMissing)
	}
	raw, err := def.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("序列化档位快照: %w", err)
	}
	return raw, nil
}

// UnmarshalProfileSnapshot 解信封并返回解析结果，是「快照为空」的可执行判据：列有
// NOT NULL DEFAULT '{}'::jsonb，库里只可能是 `{}` 而不是 nil，不能靠 len(raw)==0 判断。
// 空串/null/{}/schema 缺失/definition 缺失或为 {} 一律 ErrTaskProfileSnapshotMissing；
// 其它解析失败原样返回，不吞。信封的完整校验交给 taskprofile.ParseSnapshot，这里不
// 自己拼也不自己解 definition——两处各解一次必然漂移。
func UnmarshalProfileSnapshot(raw json.RawMessage) (*TaskProfileSnapshot, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return nil, fmt.Errorf("%w: 快照为空", ErrTaskProfileSnapshotMissing)
	}
	var envelope struct {
		Schema  int    `json:"schema"`
		Key     string `json:"key"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return nil, fmt.Errorf("解析档位快照: %w", err)
	}
	if envelope.Schema != TaskProfileSnapshotSchema || strings.TrimSpace(envelope.Key) == "" {
		return nil, fmt.Errorf("%w: 信封不完整（schema=%d key=%q）",
			ErrTaskProfileSnapshotMissing, envelope.Schema, envelope.Key)
	}
	def, err := taskprofile.ParseSnapshot(envelope.Key, trimmed)
	if err != nil {
		if errors.Is(err, taskprofile.ErrSnapshotInvalid) {
			return nil, fmt.Errorf("%w: %v", ErrTaskProfileSnapshotMissing, err)
		}
		return nil, fmt.Errorf("解析档位快照: %w", err)
	}
	// version 只取信封顶层（契约裁定 1）：它是写入时唯一的版本号位置，不从 definition
	// 段里再读一次，避免两处漂移。
	return &TaskProfileSnapshot{
		Schema:     envelope.Schema,
		Key:        envelope.Key,
		Version:    envelope.Version,
		Definition: def,
	}, nil
}

// ProfileVersionFromSnapshot 取信封顶层 version；空/不可解返回空串（DTO 用，不报错）。
func ProfileVersionFromSnapshot(raw json.RawMessage) string {
	snapshot, err := UnmarshalProfileSnapshot(raw)
	if err != nil {
		return ""
	}
	return snapshot.Version
}

// GetTaskProfile 读取任务的档位/口径/快照/冻结时间。Key=="" 是「未挂档位的老任务」，
// 不算错误（返回 Key 为空的结构体，调用方决定走通用档原路径）；Key!="" 而快照读不到
// 返回 ErrTaskProfileSnapshotMissing。
func (d *DB) GetTaskProfile(id int64) (*TaskProfile, error) {
	var (
		key    string
		stance string
		raw    json.RawMessage
		frozen *time.Time
	)
	err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,''),
 COALESCE(profile_snapshot,'{}'::jsonb), scope_frozen_at
FROM tasks WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&key, &stance, &raw, &frozen)
	if err != nil {
		return nil, err
	}
	profile := &TaskProfile{Key: key, Stance: stance, Snapshot: raw, ScopeFrozenAt: frozen}
	if key == "" {
		return profile, nil
	}
	snapshot, err := UnmarshalProfileSnapshot(raw)
	if err != nil {
		return nil, err
	}
	// 信封 key 必须与 profile 列一致：两者漂移时若照快照执行，就成了「profile 显示 A、
	// 判定按 B」，且没有任何报错。按缺失处理（拒绝启动），不回退到任一方。
	if snapshot.Key != key {
		return nil, fmt.Errorf("%w: 信封 key %q 与 profile 列 %q 不一致",
			ErrTaskProfileSnapshotMissing, snapshot.Key, key)
	}
	profile.Version = snapshot.Version
	profile.Definition = snapshot.Definition
	return profile, nil
}

// SetTaskProfile 换档写入 profile/stance/快照，并同步 mode 镜像。校验档位与口径后走
// setTaskProfileTx；0 行受影响返回 sql.ErrNoRows。快照必须与该档位同源（信封 key 一致），
// 否则拒写——否则会造出 GetTaskProfile 判成快照缺失的行。
func (d *DB) SetTaskProfile(id int64, key, stance string, snapshot json.RawMessage) error {
	key, stance, err := NormalizeTaskProfile(key, stance, "")
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(snapshot)) == 0 {
		return fmt.Errorf("换档必须带内嵌定义生成的快照")
	}
	parsed, err := UnmarshalProfileSnapshot(snapshot)
	if err != nil {
		return err
	}
	if parsed.Key != key {
		return fmt.Errorf("%w: 快照 key %q 与目标档位 %q 不一致",
			ErrTaskProfileSnapshotMissing, parsed.Key, key)
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes this a no-op
	if err := setTaskProfileTx(tx, id, key, stance, snapshot); err != nil {
		return err
	}
	return tx.Commit()
}

// setTaskProfileTx 是 tasks.profile 列的唯一写入点：profile/stance/快照与派生的 mode
// 镜像一次写齐。任务 15 的换档（同一事务里加审计行 + 告知）也必须走这里，否则运行中
// general→src 换档后 mode 仍是 standard、SRC 纪律与低危闸不生效。
func setTaskProfileTx(tx *sql.Tx, id int64, key, stance string, snapshot json.RawMessage) error {
	res, err := tx.Exec(`UPDATE tasks SET profile=$2, stance=$3, profile_snapshot=$4::jsonb,
 mode=$5, updated_at=now()
WHERE id=$1 AND deleted_at IS NULL`, id, key, stance, string(snapshot), ModeForTaskProfile(key))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// MigrateTaskProfilesV1 一次性迁移存量任务：归一 profile/stance、回填快照、冻结初始
// 范围、写 flag。整段一个事务；快照回填失败的行降级成「未挂档位」（profile 置空），
// 以免制造「挂了档位却永远起不来」的行。
func (d *DB) MigrateTaskProfilesV1() error {
	if value, _, err := d.GetSetting(taskProfilesMigrationFlag); err != nil {
		return err
	} else if value == "done" {
		return nil
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes this a no-op

	// 1) 归一存量：mode 镜像反推档位。不加 deleted_at 过滤——归档行只清空可视化列、
	// 不动 mode，一起迁移后恢复回来就是「有具体档位 + 有快照」的任务。
	if _, err := tx.Exec(`UPDATE tasks SET
 profile=CASE WHEN COALESCE(mode,'standard')='src' THEN 'src' ELSE 'general' END,
 stance='standard'
WHERE profile=''`); err != nil {
		return fmt.Errorf("迁移任务档位: %w", err)
	}

	// 2) 回填快照。失败的行降级成未挂档位并记日志，不阻断整段迁移。
	type pending struct {
		id      int64
		profile string
	}
	var rows []pending
	snapshotRows, err := tx.Query(`SELECT id, profile FROM tasks
WHERE profile<>'' AND (profile_snapshot IS NULL OR profile_snapshot='{}'::jsonb)`)
	if err != nil {
		return fmt.Errorf("查询待回填快照的任务: %w", err)
	}
	for snapshotRows.Next() {
		var item pending
		if err := snapshotRows.Scan(&item.id, &item.profile); err != nil {
			snapshotRows.Close()
			return fmt.Errorf("扫描待回填快照的任务: %w", err)
		}
		rows = append(rows, item)
	}
	if err := snapshotRows.Err(); err != nil {
		snapshotRows.Close()
		return fmt.Errorf("遍历待回填快照的任务: %w", err)
	}
	snapshotRows.Close()
	for _, item := range rows {
		raw, loadErr := profileSnapshotFor(item.profile)
		if loadErr == nil {
			if _, err := tx.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, item.id, string(raw)); err != nil {
				return fmt.Errorf("回填任务 %d 的档位快照: %w", item.id, err)
			}
			continue
		}
		// 降级成「未挂档位」时**只清 profile，故意保留这一行原来的 mode**（例如 'src'）。
		// mode 是档位的派生镜像，但它同时是 SRC 纪律段与低危闸唯一的读取源（契约裁定 7：
		// server/task_llm.go 的 taskIsSrcMode/srcLowGateFor、finding_report.go 照旧看 mode
		// 列）。profile='' 让运行期走「无 Runtime」的原始路径，mode 保持原值则让纪律段与
		// 低危闸按改动前的口径继续生效——这正是「降级成未挂档位」的意思：该行回到挂档位
		// 之前的行为，不是「半挂 SRC」（无 Runtime 却开着闸）。
		if _, err := tx.Exec(`UPDATE tasks SET profile='' WHERE id=$1`, item.id); err != nil {
			return fmt.Errorf("降级任务 %d 的档位: %w", item.id, err)
		}
		log.Printf("[taskprofile] 任务 %d 的档位 %q 无法生成快照，已降级为未挂档位: %v",
			item.id, item.profile, loadErr)
	}

	// 3) 冻结旧任务范围。存量任务的三条启动路径都不经 startPrecheck，迁移是它们唯一的
	// 冻结时机；留 NULL 会让 ListFrozenScope 把全部存量条目当成红队授权边界。
	if _, err := tx.Exec(`UPDATE tasks SET scope_frozen_at=now() WHERE scope_frozen_at IS NULL`); err != nil {
		return fmt.Errorf("冻结存量任务范围: %w", err)
	}

	// 4) 写 flag。必须用 tx.Exec：d.SetSettingContext 在事务外提交，迁移失败会留下
	// 「已完成」的假状态。
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES($1,'done')
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, taskProfilesMigrationFlag); err != nil {
		return fmt.Errorf("写入迁移开关: %w", err)
	}
	return tx.Commit()
}

// profileSnapshotFor 从内嵌目录取定义并生成快照，供迁移与创建复用。
func profileSnapshotFor(key string) (json.RawMessage, error) {
	def, err := taskprofile.Load(key)
	if err != nil {
		return nil, err
	}
	return MarshalProfileSnapshot(def)
}

// ErrTaskProfileScopeUnfrozen 表示目标档位要求初始范围，而任务已运行过却从未冻结范围。
// 此时拒绝换档（不写任何列），让调用方回 409——否则会造出「已启动过、首次启动冻结又不会再
// 发生」的红队任务，范围闸门拿不到初始边界。这种任务没有补冻结的路径，要用红队档只能新建任务。
var ErrTaskProfileScopeUnfrozen = errors.New("目标档位需要初始范围，本任务已运行过但从未冻结范围，不能换档；需要红队档请新建任务，启动前先登记测试范围")

// TaskProfileSwitch 是换档的结果视图。Changed=false 表示目标档与口径都与当前一致（幂等），
// 此时未写任何列、未写审计、未写告知。
type TaskProfileSwitch struct {
	FromProfile string
	FromVersion string
	ToProfile   string
	ToVersion   string
	Stance      string
	Actor       string
	Changed     bool
	// Repaired 为 true 表示这次没有换档：档位与口径都没变，只是原快照读不出、按当前档重建了。
	Repaired  bool
	CreatedAt time.Time
}

// SwitchTaskProfile 在一个事务里完成换档：写 profile/stance/快照/mode 镜像（经 setTaskProfileTx）、
// 覆盖式写换档告知、追加一行审计。顺序与语义见实施计划任务 15 Interfaces。
//
// 关键约定：
//   - 目标档与口径先归一，未知档位返回 taskprofile.ErrUnknownProfile、非法口径返回普通错误，
//     两者都在写任何列之前返回。
//   - 同档幂等：目标档与口径都与当前一致、且现有快照可用 → 返回 Changed=false，不写任何列。
//     同档但快照不可用（读不出，或信封 key 与档位列对不上）→ 按当前档重建快照，返回
//     Changed=true、Repaired=true，审计一行 from=to，不写换档告知、不做冻结复核（档位没变）。
//   - 冻结复核：目标档要求初始范围时，已冻结就保留原时刻（绝不改写成换档那一刻），
//     运行过但从未冻结返回 ErrTaskProfileScopeUnfrozen，从未运行则允许换档、冻结列留空。
//     运行过 = 盖过 first_run_at，或活动表里有规划轮 / agent 输出的记录（见函数内注释）。
//   - 旧快照读不出时旧版本记 ""、旧名记「未挂档位」，不阻止换档——换档正是修坏快照的手段。
//   - 审计写不进去就整体回滚（不存在无审计的换档）。
func (d *DB) SwitchTaskProfile(id int64, toProfile, stance, actor string) (*TaskProfileSwitch, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes this a no-op

	// 1) FOR UPDATE 读当前行。
	var (
		oldProfile string
		oldStance  string
		raw        json.RawMessage
		frozen     *time.Time
		firstRun   *time.Time
		agentRan   bool
	)
	// 「运行过」不能只看 first_run_at：引擎只给带超时的任务盖这个戳（server/engine_timeout.go 的
	// stampFirstRun），不带超时的任务跑过也还是 NULL。所以一并看活动表：每开始一轮规划都写一条
	// round，agent 每次输出都留 usage / thinking / tool_use / tool_result。「未启动」通知、用户输入、
	// 拦截审批是别的类别，没跑起来的任务不会因此被当成运行过。
	err = tx.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,'standard'),
 COALESCE(profile_snapshot,'{}'::jsonb), scope_frozen_at, first_run_at,
 EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id = tasks.exploration_id
     AND a.kind IN ('round','usage','thinking','tool_use','tool_result'))
FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).
		Scan(&oldProfile, &oldStance, &raw, &frozen, &firstRun, &agentRan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取任务档位行: %w", err)
	}

	// 2) 旧值，以及现有快照算不算这个档位的可用快照。坏快照（含 {}）不让换档失败：
	// 旧版本记 ""、旧名记「未挂档位」。
	fromVersion, fromName := "", "未挂档位"
	snapshotOK := false
	if snap, snapErr := UnmarshalProfileSnapshot(raw); snapErr == nil && snap != nil {
		fromVersion = snap.Version
		// 信封 key 必须与档位列一致（与 GetTaskProfile 同一口径）：对不上时照快照执行就成了
		// 「profile 显示 A、判定按 B」，按不可用处理。
		snapshotOK = snap.Key == oldProfile
		if snap.Definition != nil && strings.TrimSpace(snap.Definition.Name) != "" {
			fromName = snap.Definition.Name
		} else if strings.TrimSpace(snap.Key) != "" {
			fromName = snap.Key
		}
	}

	// 3) 目标档与口径。空 stance 沿用旧 stance；归一失败在写任何列之前返回。
	stIn := strings.TrimSpace(stance)
	if stIn == "" {
		stIn = oldStance
	}
	key, stanceOut, err := NormalizeTaskProfile(toProfile, stIn, "")
	if err != nil {
		return nil, err
	}
	def, err := taskprofile.Load(key)
	if err != nil {
		if errors.Is(err, taskprofile.ErrUnknownProfile) {
			return nil, err
		}
		return nil, fmt.Errorf("装载目标档位 %q: %w", key, err)
	}

	// 4) 同档幂等：目标档与归一口径后的旧口径一致、且现有快照可用 → 不写任何列。
	sameTarget := key == oldProfile && stanceOut == normalizeStanceValue(oldStance)
	if sameTarget && snapshotOK {
		return &TaskProfileSwitch{Changed: false}, nil
	}
	// 同档但快照不可用：不算幂等。同档再确认是修复坏快照的直接入口（换到别的档再换回来
	// 也修得好，但要操作者白换两次）。这时按当前档重建快照、写一行 from=to 的审计；档位
	// 没变，所以不做冻结复核、不写换档告知。
	repair := sameTarget

	// 5) 冻结复核。
	if def.Scope.RequireInitialScope && !repair {
		switch {
		case frozen != nil:
			// 已冻结：原样保留，绝不改写成换档那一刻。
		case firstRun != nil || agentRan:
			return nil, ErrTaskProfileScopeUnfrozen
		default:
			// 从未运行：允许换档，冻结列仍留空（首次启动由任务 13 冻结）。
		}
	}

	// 6) 生成目标档快照（信封）。失败原样返回，不回退任何档。
	snapshot, err := MarshalProfileSnapshot(def)
	if err != nil {
		return nil, err
	}

	// 7) 同事务写 profile/stance/快照/mode 镜像（唯一写入点）。
	if err := setTaskProfileTx(tx, id, key, stanceOut, snapshot); err != nil {
		return nil, err
	}

	// 8) 覆盖式写换档告知，只保留最新一条（遗留 92：告知是从 X 换到 Y 一句话，中间态无意义，
	// 全量历史在审计表）。第二次换档覆盖第一次未取走的告知。同档修复快照不写：没有「从 X
	// 换到 Y」可告知。
	if !repair {
		notice := fmt.Sprintf("本任务已从「%s」换到「%s」（规则类立即生效；提示词/工具/技能从下一次运行起）。",
			fromName, def.Name)
		if _, err := tx.Exec(`UPDATE tasks SET profile_switch_notice=$2 WHERE id=$1`, id, notice); err != nil {
			return nil, fmt.Errorf("写入换档告知: %w", err)
		}
	}

	// 9) 审计行 + 提交。审计写不进去就整体回滚。
	now := time.Now()
	if err := tx.QueryRow(`INSERT INTO task_profile_switches
 (task_id, from_profile, from_version, to_profile, to_version, stance, actor)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`,
		id, oldProfile, fromVersion, key, def.Version, stanceOut, actor).Scan(&now); err != nil {
		return nil, fmt.Errorf("写入换档审计: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &TaskProfileSwitch{
		FromProfile: oldProfile,
		FromVersion: fromVersion,
		ToProfile:   key,
		ToVersion:   def.Version,
		Stance:      stanceOut,
		Actor:       actor,
		Changed:     true,
		Repaired:    repair,
		CreatedAt:   now,
	}, nil
}

// TakeProfileSwitchNotice 取走任务的换档告知并清空列。行不存在 → 按「无告知」返回 ""。
// 必须「先 SELECT … FOR UPDATE 取值、再 UPDATE 清空」：若写成 UPDATE … SET '' … RETURNING，
// 返回的永远是清空后的空串，告知静默丢失。
func (d *DB) TakeProfileSwitchNotice(id int64) (string, error) {
	tx, err := d.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback() //nolint:errcheck // commit makes this a no-op
	var notice string
	err = tx.QueryRow(`SELECT COALESCE(profile_switch_notice,'') FROM tasks
 WHERE id=$1 AND deleted_at IS NULL FOR UPDATE`, id).Scan(&notice)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil // 行不存在 → 按「无告知」
	}
	if err != nil {
		return "", err
	}
	if notice != "" {
		if _, err := tx.Exec(`UPDATE tasks SET profile_switch_notice='' WHERE id=$1`, id); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return notice, nil
}

// normalizeStanceValue 把库里的口径列归一到合法值：空串（含 COALESCE 后仍为空的列）→ standard。
func normalizeStanceValue(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return StanceStandard
	}
	return s
}
