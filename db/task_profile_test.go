package db

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/taskprofile"
)

// openProfileTestDB 打开隔离测试库。归档/迁移类用例各自自建自清，能不依赖顺序重跑。
func openProfileTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func mustLoadProfile(t *testing.T, key string) *taskprofile.Definition {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("load profile %s: %v", key, err)
	}
	return def
}

// TestTaskProfileColumns 锁数据层四列：创建即写入档位/口径/快照，范围冻结时间保持未冻结。
func TestTaskProfileColumns(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTaskWithOptions("档位任务", "验证四列", TaskCreateOptions{Profile: "src", Stance: "no_refusal"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	got, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Profile != "src" || got.Stance != "no_refusal" {
		t.Fatalf("任务行 profile/stance = %q/%q，want src/no_refusal", got.Profile, got.Stance)
	}
	if len(bytes.TrimSpace(got.ProfileSnapshot)) == 0 {
		t.Fatal("新建任务的 profile_snapshot 为空")
	}
	if got.ScopeFrozenAt != nil {
		t.Fatalf("新建任务不应冻结范围，got %v", got.ScopeFrozenAt)
	}
	wantVersion := mustLoadProfile(t, "src").Version
	snapshot, err := UnmarshalProfileSnapshot(got.ProfileSnapshot)
	if err != nil {
		t.Fatalf("UnmarshalProfileSnapshot: %v", err)
	}
	if snapshot.Version != wantVersion {
		t.Fatalf("快照 version = %q，want %q", snapshot.Version, wantVersion)
	}
	if snapshot.Definition == nil || snapshot.Definition.Key != "src" {
		t.Fatalf("快照 definition.key 不是 src：%+v", snapshot.Definition)
	}

	tp, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("GetTaskProfile: %v", err)
	}
	if tp.Key != "src" || tp.Stance != "no_refusal" || tp.Version != wantVersion {
		t.Fatalf("GetTaskProfile = %+v，want src/no_refusal/%s", tp, wantVersion)
	}
	if tp.Definition == nil || tp.Definition.Key != "src" {
		t.Fatalf("GetTaskProfile 未解析出定义：%+v", tp.Definition)
	}
}

// TestTaskProfileCreateDefaultsToGeneral 不传档位 → general 档且 mode 镜像为 standard（不是空串）。
func TestTaskProfileCreateDefaultsToGeneral(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTask("默认档位任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	tp, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("GetTaskProfile: %v", err)
	}
	if tp.Key != "general" {
		t.Fatalf("默认档位 = %q，want general", tp.Key)
	}
	if _, err := UnmarshalProfileSnapshot(tp.Snapshot); err != nil {
		t.Fatalf("默认任务快照不可解：%v", err)
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != "standard" {
		t.Fatalf("默认任务 mode = %q err=%v，want standard", got, err)
	}
}

// TestTaskProfileCreateSrcMirrorsMode 档位决定 mode 镜像：src→src，其余→standard。
func TestTaskProfileCreateSrcMirrorsMode(t *testing.T) {
	d := openProfileTestDB(t)
	for _, tc := range []struct {
		profile string
		mode    string
	}{
		{profile: "src", mode: "src"},
		{profile: "redteam", mode: "standard"},
	} {
		task, err := d.CreateTaskWithOptions("镜像任务", "目标", TaskCreateOptions{Profile: tc.profile})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := d.GetTaskMode(task.ID); err != nil || got != tc.mode {
			t.Fatalf("profile=%s: mode = %q err=%v，want %q", tc.profile, got, err, tc.mode)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// TestTaskProfileLegacyRowEmptyKey 空 profile 是「未挂档位的老任务」：GetTaskProfile 不报快照缺失。
func TestTaskProfileLegacyRowEmptyKey(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTask("老任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`UPDATE tasks SET profile='', stance='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	tp, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("空 profile 不该报错：%v", err)
	}
	if tp.Key != "" {
		t.Fatalf("空 profile 回读 key = %q，want 空串", tp.Key)
	}
	if tp.Definition != nil || tp.Version != "" {
		t.Fatalf("空 profile 不应解析出定义：%+v", tp)
	}
}

// TestTaskProfileLegacyModeCompat 只传 mode 的老调用照样落到具体档位。
func TestTaskProfileLegacyModeCompat(t *testing.T) {
	d := openProfileTestDB(t)
	for _, tc := range []struct {
		mode    string
		profile string
	}{
		{mode: "src", profile: "src"},
		{mode: "standard", profile: "general"},
		{mode: "", profile: "general"},
	} {
		task, err := d.CreateTaskWithOptions("老调用", "目标", TaskCreateOptions{Mode: tc.mode})
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.GetTask(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Profile != tc.profile {
			t.Fatalf("mode=%q: profile = %q，want %q", tc.mode, got.Profile, tc.profile)
		}
		wantMode := "standard"
		if tc.mode == "src" {
			wantMode = "src"
		}
		if got.Mode != wantMode {
			t.Fatalf("mode=%q: 列 mode = %q，want %q", tc.mode, got.Mode, wantMode)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// TestTaskProfileNormalizeRejectsUnknown 未知档位/口径报错并列出合法值；不连库。
func TestTaskProfileNormalizeRejectsUnknown(t *testing.T) {
	if _, _, err := NormalizeTaskProfile("yolo", "standard", ""); err == nil {
		t.Fatal("未知档位应报错")
	} else {
		msg := err.Error()
		for _, want := range []string{"general", "redteam", "src"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("错误消息缺合法档位 %q：%s", want, msg)
			}
		}
	}
	if _, _, err := NormalizeTaskProfile("", "yolo", ""); err == nil {
		t.Fatal("未知口径应报错")
	}
	if key, stance, err := NormalizeTaskProfile("", "", "src"); err != nil || key != "src" || stance != "standard" {
		t.Fatalf("legacy mode 归一 = %q/%q err=%v，want src/standard", key, stance, err)
	}
}

// TestTaskProfileEmptySnapshotIsMissing 已挂档位但快照为空 → ErrTaskProfileSnapshotMissing，且不改回 general。
func TestTaskProfileEmptySnapshotIsMissing(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTask("快照缺失任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := d.GetTaskProfile(task.ID); !errors.Is(err, ErrTaskProfileSnapshotMissing) {
		t.Fatalf("err = %v，want ErrTaskProfileSnapshotMissing", err)
	}
	var profile string
	if err := d.QueryRow(`SELECT profile FROM tasks WHERE id=$1`, task.ID).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	if profile != "redteam" {
		t.Fatalf("profile 被静默改成 %q，want redteam", profile)
	}
}

// TestTaskProfileSetAndRead 换档写入 profile/stance/快照并同步 mode 镜像。
func TestTaskProfileSetAndRead(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTask("换档任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	def := mustLoadProfile(t, "redteam")
	snapshot, err := MarshalProfileSnapshot(def)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetTaskProfile(task.ID, "redteam", "standard", snapshot); err != nil {
		t.Fatalf("SetTaskProfile: %v", err)
	}
	tp, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Key != "redteam" || tp.Stance != "standard" || tp.Version != def.Version {
		t.Fatalf("回读 = %+v，want redteam/standard/%s", tp, def.Version)
	}
	if tp.Definition == nil || tp.Definition.Key != "redteam" {
		t.Fatalf("回读未解析出定义：%+v", tp.Definition)
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != "standard" {
		t.Fatalf("换档后 mode = %q err=%v，want standard", got, err)
	}
	if err := d.SetTaskProfile(task.ID, "general", "standard", mustSnapshot(t, "general")); err != nil {
		t.Fatalf("换回通用档: %v", err)
	}
	if err := d.SetTaskProfile(1<<62, "general", "standard", mustSnapshot(t, "general")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("不存在的任务 err = %v，want sql.ErrNoRows", err)
	}
}

// TestTaskProfileSnapshotKeyDriftRejected profile 列与快照信封 key 漂移时必须判快照缺失，
// 不能按其中任何一方静默执行（profile 显示 A、判定按 B 是最坏的静默错误）。
func TestTaskProfileSnapshotKeyDriftRejected(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTaskWithOptions("key 漂移任务", "目标", TaskCreateOptions{Profile: "redteam"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// 只改 profile 列，保留 redteam 的信封 → 两者不一致。
	if _, err := d.Exec(`UPDATE tasks SET profile='src' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetTaskProfile(task.ID); !errors.Is(err, ErrTaskProfileSnapshotMissing) {
		t.Fatalf("GetTaskProfile err = %v，want ErrTaskProfileSnapshotMissing", err)
	}
	// 反向写入（快照 key 与目标档位不符）也必须被拒，不能造出上面那种行。
	if err := d.SetTaskProfile(task.ID, "src", "standard", mustSnapshot(t, "redteam")); err == nil {
		t.Fatal("快照 key 与目标档位不一致时应报错")
	}
	var profile string
	if err := d.QueryRow(`SELECT profile FROM tasks WHERE id=$1`, task.ID).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	if profile != "src" {
		t.Fatalf("被拒的换档不该改 profile，got %q", profile)
	}
}

// TestTaskProfileVersionFromEnvelope 版本号只取信封顶层（契约裁定 1）：definition 段里
// 的同名字段不参与，避免两处存放同一事实后漂移。
func TestTaskProfileVersionFromEnvelope(t *testing.T) {
	raw := mustSnapshot(t, "general")
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["version"] = "from-envelope"
	if definition, ok := envelope["definition"].(map[string]any); ok {
		definition["version"] = "from-definition"
	}
	mutated, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if got := ProfileVersionFromSnapshot(mutated); got != "from-envelope" {
		t.Fatalf("ProfileVersionFromSnapshot = %q，want from-envelope（只认顶层 version）", got)
	}
}

func mustSnapshot(t *testing.T, key string) []byte {
	t.Helper()
	raw, err := MarshalProfileSnapshot(mustLoadProfile(t, key))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// preserveSetting 记下 flag 旧值，返回在 t.Cleanup 里恢复它的函数。
func preserveSetting(t *testing.T, d *DB, key string) func() {
	t.Helper()
	value, exists, err := d.GetSetting(key)
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		if exists {
			if err := d.SetSetting(key, value); err != nil {
				t.Error(err)
			}
			return
		}
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Error(err)
		}
	}
}

// profileMigrationRow 是一行会被 MigrateTaskProfilesV1 扫到的任务及其四列原值。
type profileMigrationRow struct {
	id              int64
	profile, stance string
	snapshot        string
	frozen          *time.Time
}

// snapshotProfileMigrationRows 记下迁移的全表 UPDATE 会命中的行：档位为空（归一档位）、
// 未冻结（补 scope_frozen_at）、快照待回填。
//
// 迁移本来就该覆盖全表（实现里的 UPDATE 不加行身份/时间过滤，这是有意为之），所以测试
// 必须自己收拾：库里还有别的用例留下的行，删掉 flag 重跑一遍迁移就会把它们也改了档、
// 钉了冻结时间。不写回就与「归档/迁移类用例各自自建自清、能不依赖顺序重跑」的总则冲突。
func snapshotProfileMigrationRows(t *testing.T, d *DB) []profileMigrationRow {
	t.Helper()
	rows, err := d.Query(`SELECT id, COALESCE(profile,''), COALESCE(stance,''),
 COALESCE(profile_snapshot,'{}'::jsonb)::text, scope_frozen_at
FROM tasks
WHERE profile='' OR scope_frozen_at IS NULL
   OR profile_snapshot IS NULL OR profile_snapshot='{}'::jsonb
ORDER BY id`)
	if err != nil {
		t.Fatalf("记录迁移前的任务行: %v", err)
	}
	defer rows.Close()
	var out []profileMigrationRow
	for rows.Next() {
		var r profileMigrationRow
		if err := rows.Scan(&r.id, &r.profile, &r.stance, &r.snapshot, &r.frozen); err != nil {
			t.Fatalf("扫描迁移前的任务行: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("遍历迁移前的任务行: %v", err)
	}
	return out
}

// restoreProfileMigrationRows 把记下的行逐行写回原值。任务行已被用例删掉时 UPDATE 影响
// 0 行，不算失败。
func restoreProfileMigrationRows(t *testing.T, d *DB, rows []profileMigrationRow) {
	t.Helper()
	for _, r := range rows {
		if _, err := d.Exec(`UPDATE tasks SET profile=$2, stance=$3, profile_snapshot=$4::jsonb,
 scope_frozen_at=$5 WHERE id=$1`, r.id, r.profile, r.stance, r.snapshot, r.frozen); err != nil {
			t.Errorf("写回迁移改过的任务 %d: %v", r.id, err)
		}
	}
}

// assertMigrationLeftNoTrace 复核「本用例没把迁移的副作用留在库里」：除了本用例自己造的
// 行（own），记录过的受影响行必须逐字段回到记录时的原值。
//
// 这条断言是为了让「自建自清」这个约束本身有条测试守着：只写回而不复核的话，把写回那两行
// 删掉测试照样绿（实测删掉写回后迁移会连带改掉库里 28 行别的用例留下的行，而本用例一声不
// 响地通过）。复核必须在测试体里跑，不能只放在 t.Cleanup 里——t.Cleanup 跑完测试就结束了。
func assertMigrationLeftNoTrace(t *testing.T, d *DB, rows []profileMigrationRow, own map[int64]bool) {
	t.Helper()
	for _, want := range rows {
		if own[want.id] {
			continue
		}
		var got profileMigrationRow
		got.id = want.id
		if err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,''),
 COALESCE(profile_snapshot,'{}'::jsonb)::text, scope_frozen_at
FROM tasks WHERE id=$1`, want.id).Scan(&got.profile, &got.stance, &got.snapshot, &got.frozen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue // 别的用例已经把这行删了，不算本用例的账
			}
			t.Errorf("复核任务 %d 的迁移副作用: %v", want.id, err)
			continue
		}
		if got.profile != want.profile || got.stance != want.stance || got.snapshot != want.snapshot {
			t.Errorf("迁移改过的任务 %d 没复原：profile/stance = %q/%q，want %q/%q（快照 same=%v）",
				want.id, got.profile, got.stance, want.profile, want.stance, got.snapshot == want.snapshot)
		}
		if (got.frozen == nil) != (want.frozen == nil) || (want.frozen != nil && !got.frozen.Equal(*want.frozen)) {
			t.Errorf("迁移改过的任务 %d 的 scope_frozen_at 没复原：%v，want %v", want.id, got.frozen, want.frozen)
		}
	}
}

func sameDefinition(a, b *TaskProfileSnapshot) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a.Definition, b.Definition)
}

// TestTaskProfileMigration 迁移五步：归一 → 回填快照 → 冻结范围 → 写 flag；失败行降级而非留空快照。
//
// 迁移的两条全表 UPDATE（db/task_profile.go:251-254 归一档位、:299 补冻结时间）刻意不带
// 行身份/时间过滤——迁移本来就该覆盖全表。所以本用例自己收拾：每次调迁移前记下会被扫到
// 的行（见 snapshotProfileMigrationRows），用例结束逐行写回原值，并恢复 settings 标记。
// 否则删 flag 重跑迁移会把库里别的用例留下的行也改了档、钉了冻结时间，正好违反
// openProfileTestDB 注释里「各自自建自清、能不依赖顺序重跑」的总则。
func TestTaskProfileMigration(t *testing.T) {
	d := openProfileTestDB(t)
	restoreFlag := preserveSetting(t, d, "task_profiles_v1")
	t.Cleanup(restoreFlag)

	const flag = "task_profiles_v1"
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	// 旁观行：迁移前就是「已挂 general 档 + 快照齐全 + 已冻结」，迁移不该改写它的任何一列。
	// 它守的是「自建自清」的反面——全表 UPDATE 只该动需要归一/冻结的行。
	bystander, err := d.CreateTaskWithOptions("迁移旁观行", "不该被迁移改动", TaskCreateOptions{Profile: "general"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(bystander.ID) })
	if _, err := d.Exec(`UPDATE tasks SET scope_frozen_at=now() - interval '1 day' WHERE id=$1`, bystander.ID); err != nil {
		t.Fatal(err)
	}
	bystanderBefore, err := d.GetTask(bystander.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 本用例自己造的迁移目标行先建好再记录，之后每次迁移前重记一次全表的受影响行。
	src, err := d.CreateTaskWithOptions("迁移 A", "目标", TaskCreateOptions{Mode: "src"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(src.ID) })
	std, err := d.CreateTaskWithOptions("迁移 B", "目标", TaskCreateOptions{Mode: "standard"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(std.ID) })

	ids := []int64{src.ID, std.ID}
	own := map[int64]bool{bystander.ID: true, src.ID: true, std.ID: true}
	if _, err := d.Exec(`UPDATE tasks SET profile='', stance='', profile_snapshot='{}'::jsonb, scope_frozen_at=NULL WHERE id=ANY($1::bigint[])`, ids); err != nil {
		t.Fatal(err)
	}

	firstRunRows := snapshotProfileMigrationRows(t, d)
	t.Cleanup(func() { restoreProfileMigrationRows(t, d, firstRunRows) })
	if err := d.MigrateTaskProfilesV1(); err != nil {
		t.Fatalf("MigrateTaskProfilesV1: %v", err)
	}
	for _, tc := range []struct {
		id   int64
		want string
	}{
		{id: src.ID, want: "src"},
		{id: std.ID, want: "general"},
	} {
		row, err := d.GetTask(tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if row.Profile != tc.want {
			t.Fatalf("任务 %d 迁移后 profile = %q，want %q", tc.id, row.Profile, tc.want)
		}
		if _, err := UnmarshalProfileSnapshot(row.ProfileSnapshot); err != nil {
			t.Fatalf("任务 %d 迁移后快照不可解：%v", tc.id, err)
		}
		if row.ScopeFrozenAt == nil {
			t.Fatalf("任务 %d 迁移后 scope_frozen_at 仍为空", tc.id)
		}
	}

	before := map[int64]time.Time{}
	for _, id := range ids {
		row, err := d.GetTask(id)
		if err != nil {
			t.Fatal(err)
		}
		before[id] = *row.ScopeFrozenAt
	}
	// 旁观行必须一个字节都没变：迁移只该动需要归一/冻结的行。
	bystanderAfter, err := d.GetTask(bystander.ID)
	if err != nil {
		t.Fatal(err)
	}
	if bystanderAfter.Profile != bystanderBefore.Profile || bystanderAfter.Stance != bystanderBefore.Stance {
		t.Fatalf("迁移改写了旁观行的 profile/stance：%q/%q → %q/%q",
			bystanderBefore.Profile, bystanderBefore.Stance, bystanderAfter.Profile, bystanderAfter.Stance)
	}
	if !bytes.Equal(bytes.TrimSpace(bystanderAfter.ProfileSnapshot), bytes.TrimSpace(bystanderBefore.ProfileSnapshot)) {
		t.Fatal("迁移重建了旁观行已挂档位的快照（profile_snapshot 变了）")
	}
	if bystanderAfter.ScopeFrozenAt == nil || !bystanderAfter.ScopeFrozenAt.Equal(*bystanderBefore.ScopeFrozenAt) {
		t.Fatalf("迁移改写了旁观行已冻结的 scope_frozen_at：%v → %v",
			bystanderBefore.ScopeFrozenAt, bystanderAfter.ScopeFrozenAt)
	}
	if err := d.MigrateTaskProfilesV1(); err != nil {
		t.Fatalf("第二次迁移应早退：%v", err)
	}
	for _, id := range ids {
		row, err := d.GetTask(id)
		if err != nil {
			t.Fatal(err)
		}
		if !row.ScopeFrozenAt.Equal(before[id]) {
			t.Fatalf("flag 生效后任务 %d 的冻结时间被改写：%v → %v", id, before[id], row.ScopeFrozenAt)
		}
	}

	// 第 6 步：flag 已写 done，必须重新删除才会再跑一遍。
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	broken, err := d.CreateTask("迁移 C", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(broken.ID) })
	if _, err := d.Exec(`UPDATE tasks SET profile='yolo', stance='standard', profile_snapshot='{}'::jsonb WHERE id=$1`, broken.ID); err != nil {
		t.Fatal(err)
	}
	secondRunRows := snapshotProfileMigrationRows(t, d)
	t.Cleanup(func() { restoreProfileMigrationRows(t, d, secondRunRows) })
	if err := d.MigrateTaskProfilesV1(); err != nil {
		t.Fatalf("快照回填失败不得阻断迁移：%v", err)
	}
	row, err := d.GetTask(broken.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.Profile != "" {
		t.Fatalf("不可解析档位的行应降级成空 profile，got %q", row.Profile)
	}
	// 降级只清 profile，故意保留原 mode（评审 #25 裁定：它继续按改动前的 mode 链路走）。
	if row.Mode != "standard" {
		t.Fatalf("降级行的 mode 被改写成 %q，want standard（原值）", row.Mode)
	}
	// 两份记录里的旁观行都在 own 之外；先写回再复核，复核要在测试体里跑（t.Cleanup 时
	// 已经没法再判失败的意义）。
	restoreProfileMigrationRows(t, d, firstRunRows)
	restoreProfileMigrationRows(t, d, secondRunRows)
	own[broken.ID] = true
	assertMigrationLeftNoTrace(t, d, firstRunRows, own)
	assertMigrationLeftNoTrace(t, d, secondRunRows, own)
}

// TestTaskArchivePreservesProfileAfterRestore 归档→恢复后四列逐字段不变。
func TestTaskArchivePreservesProfileAfterRestore(t *testing.T) {
	d := openProfileTestDB(t)
	task, err := d.CreateTaskWithOptions("档位归档任务", "归档验证", TaskCreateOptions{Profile: "redteam", Stance: "no_refusal"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET scope_frozen_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	beforeTask, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	beforeSnapshot, err := UnmarshalProfileSnapshot(beforeTask.ProfileSnapshot)
	if err != nil {
		t.Fatal(err)
	}

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	// 归档→恢复之间把四列全打乱：归档收尾（db/task_archives_restore.go:127-132）本来就不
	// 清这四列，归档期间没人动它们，若不清掉，恢复时写不写回都是原值、断言恒真（这条
	// 完成标准就白测了）。打乱之后还能回到归档前的值，才证明恢复真的写了这四列。
	if _, err := d.Exec(`UPDATE tasks SET profile='', stance='', profile_snapshot='{}'::jsonb,
 scope_frozen_at=NULL WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	// 此时任务行是归档桩（deleted_at 非空），GetTaskProfile 按「活任务」口径查不到它，
	// 所以直接查列确认打乱生效。
	var scrambledProfile, scrambledStance, scrambledSnapshot string
	var scrambledFrozen *time.Time
	if err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,''),
 COALESCE(profile_snapshot,'{}'::jsonb)::text, scope_frozen_at
FROM tasks WHERE id=$1`, task.ID).Scan(&scrambledProfile, &scrambledStance, &scrambledSnapshot, &scrambledFrozen); err != nil {
		t.Fatal(err)
	}
	if scrambledProfile != "" || scrambledStance != "" || scrambledSnapshot != "{}" || scrambledFrozen != nil {
		t.Fatalf("打乱没生效：profile=%q stance=%q snapshot=%s frozen=%v",
			scrambledProfile, scrambledStance, scrambledSnapshot, scrambledFrozen)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 600); err != nil {
		t.Fatal(err)
	}

	after, err := d.GetTask(task.ID)
	if err != nil || after == nil {
		t.Fatalf("恢复后任务 = %+v, %v", after, err)
	}
	if after.Profile != beforeTask.Profile || after.Stance != beforeTask.Stance {
		t.Fatalf("归档往返 profile/stance = %q/%q，want %q/%q",
			after.Profile, after.Stance, beforeTask.Profile, beforeTask.Stance)
	}
	if after.ScopeFrozenAt == nil || !after.ScopeFrozenAt.Equal(*beforeTask.ScopeFrozenAt) {
		t.Fatalf("归档往返 scope_frozen_at = %v，want %v", after.ScopeFrozenAt, beforeTask.ScopeFrozenAt)
	}
	afterSnapshot, err := UnmarshalProfileSnapshot(after.ProfileSnapshot)
	if err != nil {
		t.Fatalf("恢复后快照不可解：%v", err)
	}
	if afterSnapshot.Key != beforeSnapshot.Key || afterSnapshot.Version != beforeSnapshot.Version {
		t.Fatalf("归档往返快照 key/version = %q/%q，want %q/%q",
			afterSnapshot.Key, afterSnapshot.Version, beforeSnapshot.Key, beforeSnapshot.Version)
	}
	if !sameDefinition(afterSnapshot, beforeSnapshot) {
		t.Fatal("归档往返后快照定义内容变化")
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != "standard" {
		t.Fatalf("恢复后 mode = %q err=%v，want standard", got, err)
	}
}
