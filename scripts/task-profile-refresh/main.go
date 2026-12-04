// task-profile-refresh 把存量任务的档位快照刷新到当前定义。
//
// 档位定义升级后，老任务还停在建任务（或上次换档）那一刻的快照上，新规则对它们不生效。做法与
// 界面上「换一次档」是同一条落库路径——换到中转档再换回来（db.SwitchTaskProfile，审计一起写），
// 然后把换档告知取走（档位其实没变，没什么可告知的），再核对档位 / 口径 / 模式都没变。
//
// 给运维在实例停着的时候用：换档接口还会清进程内的档位缓存，离线没有缓存可清，下一次启动按
// 刷新后的行装载。实例还在监听时拒绝执行，除非显式 -force。只支持通用与 SRC 两档。
//
// 注意：连库用的是实例同一套 db.Open，会顺带执行与实例启动相同的幂等 schema 迁移与内置数据种子
// （连接串指向的库不存在时还会把它建出来）。所以「只看计划」不动的只是任务的档位 / 快照，不是整个库零写入。
//
// 用法（在仓库根目录；连接串取环境变量 ARTEX_PG_DSN 或 config.json，不打印）：
//
//	GOFLAGS=-mod=readonly go run ./scripts/task-profile-refresh                 # 只看计划（不动任务的档位 / 快照）
//	GOFLAGS=-mod=readonly go run ./scripts/task-profile-refresh -apply          # 刷新全部未删除任务
//	GOFLAGS=-mod=readonly go run ./scripts/task-profile-refresh -apply -tasks 4,19
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/taskprofile"
)

// refreshActor 写进换档审计表的执行者。
const refreshActor = "ops-refresh"

// plan 是对一个任务的刷新计划与结果。
type plan struct {
	TaskID      int64  `json:"task_id"`
	Profile     string `json:"profile"`
	Stance      string `json:"stance"`
	FromVersion string `json:"from_version"`
	ToVersion   string `json:"to_version"`
	Detour      string `json:"detour,omitempty"`
	Already     bool   `json:"already_current"`
	Notice      string `json:"notice,omitempty"` // 被取走的换档告知（只记录，不交给下一次运行）
}

// detourProfile 是中转档：通用 ↔ SRC。
func detourProfile(key string) (string, error) {
	switch key {
	case "general":
		return "src", nil
	case "src":
		return "general", nil
	}
	return "", fmt.Errorf("档位 %q 不在刷新范围内（只支持 general / src）", key)
}

// sameSnapshot 报告库里存的快照与当前定义是不是同一份内容。两边都解成通用值再按固定键序重新
// 序列化后逐字节比：库是 jsonb，键序与空白和写入时不一定一样；数字两边统一按浮点写。
func sameSnapshot(stored json.RawMessage, def *taskprofile.Definition) (bool, error) {
	current, err := db.MarshalProfileSnapshot(def)
	if err != nil {
		return false, err
	}
	a, err := canonicalJSON(stored)
	if err != nil {
		return false, fmt.Errorf("解析现有快照: %w", err)
	}
	b, err := canonicalJSON(current)
	if err != nil {
		return false, fmt.Errorf("解析当前定义的快照: %w", err)
	}
	return bytes.Equal(a, b), nil
}

// canonicalJSON 把一段 JSON 解成通用值再写回去（Go 的 map 键序固定）。
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// planRefresh 比的是快照内容而不是版本号：3.5 改过档位定义却没升版本号，光比版本会把旧快照当成
// 最新。内容与当前定义一致就不动，否则经中转档换一圈。
func planRefresh(id int64, cur *db.TaskProfile, def *taskprofile.Definition) (plan, error) {
	p := plan{TaskID: id, Profile: cur.Key, Stance: cur.Stance, FromVersion: cur.Version, ToVersion: def.Version}
	same, err := sameSnapshot(cur.Snapshot, def)
	if err != nil {
		return p, err
	}
	if same {
		p.Already = true
		return p, nil
	}
	detour, err := detourProfile(cur.Key)
	if err != nil {
		return p, err
	}
	p.Detour = detour
	return p, nil
}

// sameStance 比口径：空串与 standard 是一回事（换档落库时空口径会写成 standard）。
func sameStance(a, b string) bool {
	if a == "" {
		a = db.StanceStandard
	}
	if b == "" {
		b = db.StanceStandard
	}
	return a == b
}

// refreshTask 把一个任务的档位快照刷新到当前定义。第一程换不到中转档时任务原样不动；
// 第二程换不回来时任务会停在中转档上，错误里写明它现在在哪。
func refreshTask(pg *db.DB, id int64) (plan, error) {
	cur, err := pg.GetTaskProfile(id)
	if err != nil {
		return plan{}, err
	}
	if cur.Key == "" {
		return plan{}, fmt.Errorf("任务 %d 未挂档位（旧任务），不在刷新范围内", id)
	}
	def, err := taskprofile.Load(cur.Key)
	if err != nil {
		return plan{}, err
	}
	p, err := planRefresh(id, cur, def)
	if err != nil || p.Already {
		return p, err
	}
	before, err := pg.GetTask(id)
	if err != nil {
		return p, err
	}
	for _, key := range []string{p.Detour, p.Profile} {
		res, err := pg.SwitchTaskProfile(id, key, p.Stance, refreshActor)
		if err != nil {
			return p, whereIs(pg, id, fmt.Errorf("换到 %s 失败: %w", key, err))
		}
		if res == nil || !res.Changed {
			return p, whereIs(pg, id, fmt.Errorf("换到 %s 没有落库", key))
		}
	}
	p.Notice, err = pg.TakeProfileSwitchNotice(id)
	if err != nil {
		return p, fmt.Errorf("取走换档告知: %w", err)
	}
	after, err := pg.GetTask(id)
	if err != nil {
		return p, err
	}
	tp, err := pg.GetTaskProfile(id)
	if err != nil {
		return p, err
	}
	same, err := sameSnapshot(tp.Snapshot, def)
	if err != nil {
		return p, fmt.Errorf("刷新后比对快照: %w", err)
	}
	if after.Profile != before.Profile || !sameStance(after.Stance, before.Stance) || after.Mode != before.Mode || !same {
		return p, fmt.Errorf("刷新后核对不上：之前 profile=%q stance=%q mode=%q，之后 profile=%q stance=%q mode=%q 快照版本=%q",
			before.Profile, before.Stance, before.Mode, after.Profile, after.Stance, after.Mode, tp.Version)
	}
	return p, nil
}

// whereIs 在出错时补一句任务现在的档位（换不回来时它停在中转档上）。
func whereIs(pg *db.DB, id int64, err error) error {
	if tp, terr := pg.GetTaskProfile(id); terr == nil {
		return fmt.Errorf("%w（任务 %d 现在停在 %q 档）", err, id, tp.Key)
	}
	return err
}

// planOnly 只算计划，不动任务的档位 / 快照（连库本身仍走 db.Open，见文件头的注意事项）。
func planOnly(pg *db.DB, id int64) (plan, error) {
	cur, err := pg.GetTaskProfile(id)
	if err != nil {
		return plan{}, err
	}
	if cur.Key == "" {
		return plan{}, fmt.Errorf("任务 %d 未挂档位（旧任务），不在刷新范围内", id)
	}
	def, err := taskprofile.Load(cur.Key)
	if err != nil {
		return plan{}, err
	}
	return planRefresh(id, cur, def)
}

func taskIDs(pg *db.DB, only string) ([]int64, error) {
	if strings.TrimSpace(only) == "" {
		rows, err := pg.Query(`SELECT id FROM tasks WHERE deleted_at IS NULL ORDER BY id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		ids := []int64{}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		return ids, rows.Err()
	}
	ids := []int64{}
	for _, part := range strings.Split(only, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("任务号 %q 不对", part)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// serverUp 报告实例是否还在这个地址上监听。
func serverUp(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// emit 把一条结果写到标准输出。写不出去（管道下游提前退出）要报错：不然人拿着半截结果，退出码却是 0。
func emit(encoder *json.Encoder, v any) error {
	if err := encoder.Encode(v); err != nil {
		return fmt.Errorf("结果写不到标准输出: %w", err)
	}
	return nil
}

func run(args []string, stdout *json.Encoder) int {
	fs := flag.NewFlagSet("task-profile-refresh", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "真正执行（不带只打印计划）")
	only := fs.String("tasks", "", "只处理这些任务号（逗号分隔）；不带 = 全部未删除任务")
	addr := fs.String("server", "127.0.0.1:8787", "实例的监听地址：还在监听就拒绝执行")
	force := fs.Bool("force", false, "实例在监听也执行（不建议：进程内的档位缓存不会失效）")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dsn, source, err := config.PostgresDSN()
	if err != nil {
		log.Printf("读不到数据库配置: %v", err)
		return 2
	}
	pg, err := db.Open(dsn)
	if err != nil {
		log.Printf("连库失败: %v", err)
		return 2
	}
	defer pg.Close()
	log.Printf("数据库配置来源: %s", source)
	log.Print("连库走的是实例同一套 db.Open：会执行与实例启动相同的幂等 schema 迁移与内置数据种子（只看计划也一样）")
	if *apply && !*force && serverUp(*addr) {
		log.Printf("实例还在 %s 上监听：先停掉实例再刷新（进程内的档位缓存离线清不掉）；确认无妨就加 -force", *addr)
		return 2
	}
	ids, err := taskIDs(pg, *only)
	if err != nil {
		log.Printf("%v", err)
		return 2
	}
	failed := []int64{}
	for _, id := range ids {
		p, err := planOnly(pg, id)
		if err == nil && *apply {
			p, err = refreshTask(pg, id)
		}
		if err == nil {
			err = emit(stdout, p)
			if err == nil {
				continue
			}
		}
		if outErr := emit(stdout, map[string]any{"task_id": id, "error": err.Error()}); outErr != nil {
			// 标准输出已经写不出去，只剩日志能说。
			log.Print(err)
		}
		failed = append(failed, id)
	}
	if len(failed) > 0 {
		log.Printf("失败的任务 %d 个：%v（换不回来的停在别的档上，看它那条 error 的末尾）", len(failed), failed)
	}
	log.Printf("任务 %d 个，失败 %d 个，模式：%s", len(ids), len(failed), map[bool]string{true: "执行", false: "只看计划"}[*apply])
	if len(failed) > 0 {
		return 1
	}
	return 0
}

func main() {
	log.SetFlags(log.LstdFlags)
	encoder := json.NewEncoder(os.Stdout)
	os.Exit(run(os.Args[1:], encoder))
}
