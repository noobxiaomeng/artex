package dbtest

// 这十条都是**带函数体**的真实测试（不是声明骨架）：函数体就是行尾注释写的断言。
// Step 2 的红来自 DBName / ResolveDSN / DSN / Main / 三个常量 / 两个哨兵都还没定义，
// 即 `FAIL github.com/Autumn-27/artex/internal/dbtest [build failed]`。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	dsnURL     = "postgres://u:p@h:5433/artex_test?sslmode=disable"
	dsnKeyword = "host=h port=5433 dbname=artex_test user=u"
	dsnProd    = "postgres://u:p@127.0.0.1:5433/artex?sslmode=disable"
	dsnGarbage = "::not a dsn::"
	// 解析得通、库名也对，但连不上：用来覆盖 Main 的连接失败路径。
	dsnUnreachable = "host=127.0.0.1 port=1 dbname=artex_test user=u connect_timeout=1"
)

// pinDBEnv 钉死 pgconn.ParseConfig 会合并进来的 PGDATABASE，让这几条用例在任何
// shell / 机器上都只看入参 DSN 的库名（parseEnvSettings 会把它并进 settings）。
func pinDBEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PGDATABASE", "")
}

func TestDBNameParsesURL(t *testing.T) { // postgres://…/artex_test → "artex_test"
	pinDBEnv(t)
	name, err := DBName(dsnURL)
	if err != nil || name != TestDBName {
		t.Fatalf("DBName(%q)=%q, %v; want %q, nil", dsnURL, name, err, TestDBName)
	}
}

func TestDBNameParsesKeywordDSN(t *testing.T) { // host=… dbname=artex_test → "artex_test"
	pinDBEnv(t)
	name, err := DBName(dsnKeyword)
	if err != nil || name != TestDBName {
		t.Fatalf("DBName(%q)=%q, %v; want %q, nil", dsnKeyword, name, err, TestDBName)
	}
}

// 契约：DBName 只报解析错误，库名判定在 ResolveDSN。
func TestDBNameDoesNotJudgeDatabaseName(t *testing.T) {
	pinDBEnv(t)
	name, err := DBName(dsnProd)
	if err != nil || name != "artex" {
		t.Fatalf("DBName(%q)=%q, %v; want \"artex\", nil", dsnProd, name, err)
	}
}

// 错误文案是任务 02 探针区分「停在守卫上」与「停在别的原因上」的依据，所以在 01 就钉住。
func TestResolveDSNRequiresEnv(t *testing.T) {
	_, err := ResolveDSN("")
	if !errors.Is(err, ErrMissingDSN) {
		t.Fatalf("err=%v; want ErrMissingDSN", err)
	}
	if !strings.Contains(err.Error(), EnvDSN) {
		t.Fatalf("err=%q must name %s so callers can tell a guard verdict apart", err, EnvDSN)
	}
}

func TestResolveDSNTrimsWhitespaceOnly(t *testing.T) {
	if _, err := ResolveDSN(" \t\n "); !errors.Is(err, ErrMissingDSN) {
		t.Fatalf("err=%v; want ErrMissingDSN", err)
	}
}

func TestResolveDSNRejectsOtherDatabase(t *testing.T) {
	_, err := ResolveDSN(dsnProd)
	if !errors.Is(err, ErrNotTestDatabase) {
		t.Fatalf("err=%v; want ErrNotTestDatabase", err)
	}
	if !strings.Contains(err.Error(), EnvDSN) || !strings.Contains(err.Error(), TestDBName) {
		t.Fatalf("err=%q must name %s and %s", err, EnvDSN, TestDBName)
	}
}

func TestResolveDSNAcceptsTestDatabase(t *testing.T) {
	got, err := ResolveDSN(dsnURL)
	if err != nil || got != dsnURL {
		t.Fatalf("ResolveDSN=%q, %v; want the raw value back", got, err)
	}
	// 首尾空白在通过校验后被 TrimSpace 掉：环境变量里带换行是常见事故，
	// 不能让 \n 原样落到 pgx 的连接串里。
	got, err = ResolveDSN("  " + dsnURL + "\n")
	if err != nil || got != dsnURL {
		t.Fatalf("ResolveDSN with surrounding whitespace=%q, %v; want %q (trimmed)", got, err, dsnURL)
	}
}

func TestResolveDSNRejectsGarbage(t *testing.T) {
	_, err := ResolveDSN(dsnGarbage)
	if err == nil {
		t.Fatal("garbage DSN must be rejected")
	}
	if errors.Is(err, ErrMissingDSN) || errors.Is(err, ErrNotTestDatabase) {
		t.Fatalf("err=%v; a parse failure must not be reported as a guard verdict", err)
	}
}

// fatalfTB 嵌入真实的 *testing.T 以满足 testing.TB 的私有方法 private()
// （E:\go\src\testing\testing.go:998-1001），只拦下 Fatalf / Skip*。
type fatalfTB struct {
	testing.TB
	fatals int
	skips  int
	msg    string
}

func (f *fatalfTB) Helper() {}

func (f *fatalfTB) Fatalf(format string, args ...any) {
	f.fatals++
	f.msg = fmt.Sprintf(format, args...)
}

func (f *fatalfTB) Skip(args ...any)                 { f.skips++ }
func (f *fatalfTB) Skipf(format string, args ...any) { f.skips++ }
func (f *fatalfTB) SkipNow()                         { f.skips++ }

// 完成标准里「DSN 三种情况都 Fatalf」的可核验形式：四种失败输入各 Fatalf 一次、0 次 Skip，
// 另一种被接受的 DSN 不 Fatalf 且原样返回。
func TestDSNFailsInsteadOfSkipping(t *testing.T) {
	cases := []struct {
		label string
		raw   string
		fatal bool
	}{
		{"missing", "", true},
		{"blank", " \t\n ", true},
		{"other database", dsnProd, true},
		{"unparseable", dsnGarbage, true},
		{"accepted", dsnURL, false},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			t.Setenv(EnvDSN, c.raw)
			fake := &fatalfTB{TB: t}
			got := DSN(fake)
			if fake.skips != 0 {
				t.Fatalf("DSN skipped %d times; it must fail, never skip", fake.skips)
			}
			if !c.fatal {
				if fake.fatals != 0 {
					t.Fatalf("Fatalf called %d times on an accepted DSN: %q", fake.fatals, fake.msg)
				}
				if got != c.raw {
					t.Fatalf("DSN=%q; want the raw env value", got)
				}
				return
			}
			if fake.fatals != 1 {
				t.Fatalf("Fatalf calls=%d; want 1", fake.fatals)
			}
			if fake.msg == "" {
				t.Fatal("Fatalf message is empty")
			}
			if got != "" {
				t.Fatalf("DSN=%q after Fatalf; want empty string", got)
			}
		})
	}
}

// 这两条兜住 DBName / ResolveDSN 的分工，避免后续有人为了让探针变绿去改它们的语义。
// 关键点：DBName 只解析、不拒收；拒收在 ResolveDSN。对着 DBName 断言「必须报错」会恒红。
func TestResolveDSNAcceptsTestNameForFixture(t *testing.T) {
	pinDBEnv(t)
	if _, err := ResolveDSN(dsnURL); err != nil {
		t.Fatalf("%s must be accepted, got %v", TestDBName, err)
	}
	if _, err := ResolveDSN("   "); !errors.Is(err, ErrMissingDSN) {
		t.Fatalf("blank DSN must report ErrMissingDSN, got %v", err)
	}
}

func TestResolveDSNRejectsProductionDBNameIsNotDBName(t *testing.T) {
	pinDBEnv(t)
	if _, err := ResolveDSN(dsnProd); !errors.Is(err, ErrNotTestDatabase) {
		t.Fatalf("production database name must be refused by ResolveDSN with ErrNotTestDatabase, got %v", err)
	}
	if name, err := DBName(dsnProd); err != nil || name != "artex" {
		t.Fatalf("DBName only parses: got (%q,%v), want (\"artex\",nil)", name, err)
	}
}

// TestProbeSelf 只当探针的目标用：它必须依赖缺 DSN 就 Fatal 的路径，
// 否则 ProveRefusesMissingDSN 会因为它「还能 Skip 过去」而红。
func TestProbeSelf(t *testing.T) { _ = DSN(t) }

// internal/dbtest 自己没有 TestMain，所以只能用测试级探针：本包的 DSN 必须
// 在缺 DSN / 库名不对时让测试失败，而不是跳过或照跑。
func TestRefusesMissingDSN(t *testing.T)      { ProveRefusesMissingDSN(t, "TestProbeSelf") }
func TestRefusesNonTestDatabase(t *testing.T) { ProveRefusesNonTestDatabase(t, "TestProbeSelf") }

// Main 的失败路径：四种不合规 DSN + 一种连不上 + 加锁失败，都必须 return 1
// （一个测试都不跑）。这些用例都在 m.Run() 之前返回，所以传 nil 不会 panic；
// 不要给能通过的 DSN 传 nil。
//
// 全部做成子测试，是因为两条计划门禁（01.md:278/:289/:297、02.md:437）都是
// -run 正则点名：任务 01 那条只认 TestDBName.* / TestResolveDSN.* /
// TestDSNFailsInsteadOfSkipping / TestMainRefusesToRunWithoutTestDatabase，
// 任务 02 那条认它自己新加的五个名字。单独命名成别的顶层测试就等于让护栏落在
// 门禁之外——门禁改回去也不响。第四个子测试
// "every top-level test is inside the plan gate" 机械地钉这件事，不再靠这句注释
// 自述。它们钉的都是 Main 装配期的契约，归在这个名字下语义成立。
func TestMainRefusesToRunWithoutTestDatabase(t *testing.T) {
	// 先取一份真实的隔离库 DSN：下面的循环会用 t.Setenv 把 EnvDSN 换成各种
	// 坏值（子测试继承父测试的 env），加锁子测试需要一个真连得上的 DSN。
	// 这里顺带也是「正常环境下守卫不误拒」的证词。
	realDSN := DSN(t)

	for _, raw := range []string{"", " \t\n ", dsnProd, dsnGarbage, dsnUnreachable} {
		t.Setenv(EnvDSN, raw)
		if code := Main(nil); code != 1 {
			t.Fatalf("Main(nil) with %q returned %d; want 1", raw, code)
		}
	}

	// 等锁与拨号是两件事，时限不能共用：`go test` 并行跑包，而每个 DB 包都拿同一把
	// 跨包锁，排最后的包要等前面所有套件跑完。基线单套件耗时 db 56.7s、server 158.2s、
	// agent 166.6s（samples/wf-logs/baseline-gotest.log:14/:742954/:742985），四个包排队
	// 就接近 10 分钟。把 30s 的拨号时限复用给等锁，第二个包一换 TestMain 门禁就会红。
	t.Run("lock wait budget", func(t *testing.T) {
		// 基线里最慢的一个套件约 167s，留到能等完至少 4 个排队套件的余量。
		const slowestBaselineSuite = 170 * time.Second
		if minWait := 4 * slowestBaselineSuite; lockWaitTimeout < minWait {
			t.Fatalf("lockWaitTimeout=%v; must cover at least %v of queued suites", lockWaitTimeout, minWait)
		}
		// 包装脚本给每个包 -timeout 30m（scripts/artex-wf.py:236-237）。等锁时限得在它
		// 之内，否则排到队尾时先撞 go test 的整包超时 panic，而不是打我们自己的 stderr。
		if lockWaitTimeout >= 30*time.Minute {
			t.Fatalf("lockWaitTimeout=%v; must stay under the wrapper's per-package -timeout 30m", lockWaitTimeout)
		}
		// 拨号仍要快速失败：库没起时不能让套件干等几分钟。
		if connectTimeout > time.Minute {
			t.Fatalf("connectTimeout=%v; dialing must fail fast", connectTimeout)
		}
	})

	// sql.Open("pgx", …) 对任何字符串都返回 nil error：pgx 的 stdlib Driver 实现了
	// driver.DriverContext（jackc/pgx/v5/stdlib sql.go:335-337 的 OpenConnector 恒返回
	// nil error），database/sql 的 Open 因此只把 DSN 交给 connector、不解析也不拨号
	// （/e/go/src/database/sql/sql.go:873-879）。这条钉的是 Main 里那个 Open 错误分支
	// 在今天的驱动下不可达——若哪天驱动不再实现 DriverContext，这条会先红，提示需要
	// 真的去测那个分支。
	t.Run("open never rejects dsn", func(t *testing.T) {
		for _, raw := range []string{"unregistered-driver-probe"} {
			sqlDB, err := sql.Open("pgx", raw)
			if err != nil {
				t.Fatalf("sql.Open(\"pgx\", %q) err=%v; today's driver never parses here", raw, err)
			}
			sqlDB.Close() //nolint:errcheck
		}
	})

	// 门禁本身：本包任何顶层 Test 不被计划门禁的 -run 正则匹配，就等于护栏落在
	// 门禁之外。挂在这个名字下，检查才在自己的门禁口径内。
	t.Run("every top-level test is inside the plan gate", checkPlanGateCoversEveryTopLevelTest)

	// AssertCurrentDatabase 的判定（夹具层「实际连上的是哪个库」核验）。
	t.Run("current database verdict", func(t *testing.T) {
		pinDBEnv(t)
		if err := CheckDatabaseName(TestDBName, nil); err != nil {
			t.Fatalf("correct database must pass, got %v", err)
		}
		err := CheckDatabaseName("artex", nil)
		if !errors.Is(err, ErrNotTestDatabase) {
			t.Fatalf("production database name must be refused with ErrNotTestDatabase, got %v", err)
		}
		if !strings.Contains(err.Error(), `"artex"`) || !strings.Contains(err.Error(), TestDBName) {
			t.Fatalf("refusal must name both databases, got %q", err)
		}
		sentinel := errors.New("connection closed")
		if err := CheckDatabaseName("", sentinel); !errors.Is(err, sentinel) {
			t.Fatalf("a query error must be passed through, got %v", err)
		}
	})

	// Main 的第三个可达拒绝出口（加锁失败）。放在这里而不是独立顶层测试，是为了
	// 落在两条计划门禁的 -run 正则之内——上一个子测试就是钉这件事的。
	t.Run("advisory lock unavailable", func(t *testing.T) { refuseWhenLockUnavailable(t, realDSN) })
}

// refuseWhenLockUnavailable 覆盖 Main 的第三个可达拒绝出口：拿不到跨包 advisory
// lock。事实口径（不要再写成「四个失败分支都被覆盖」）：
//
//   - Main 里写了 4 个 `return 1`，其中 sql.Open 那个在 pgx 的 DriverContext 下
//     不可达（见上面 "open never rejects dsn"），所以可达出口是 3 个：
//     ResolveDSN 校验、取连接（Conn）、加锁；
//   - TestMainRefusesToRunWithoutTestDatabase 覆盖前 2 个；
//   - 本子测试覆盖第 3 个（加锁）。两者合起来才是 3/3，不是 4/4。
//
// 它是子测试而不是独立顶层测试，是因为两条计划门禁（01.md:278/:289/:297、
// 02.md:437）都是 -run 正则点名，独立命名等于让这段覆盖落在门禁之外；同文件
// "every top-level test is inside the plan gate" 会因此变红。
//
// dsn 由父测试传入而不是这里再调 DSN(t)：父测试的循环已经用 t.Setenv 把 EnvDSN
// 换成了坏值，子测试继承同一份 env。
//
// 加锁失败在真实套件里要「库已连上 + 锁被别人占着」才发生；这里用一个 holder
// 连接占住 AdvisoryLockKey，再把等待上限经 EnvLockWait 调到亚秒级，使拒绝在测试
// 时限内可观察。传 nil 是安全的：Main 在 m.Run() 之前就 return 1，若它真的拿到
// 锁走到 m.Run()，nil 会让测试以 panic 变红（不会静默通过）。
func refuseWhenLockUnavailable(t *testing.T, dsn string) {
	t.Helper()

	// holder 排队抢的是和 Main 同一把跨包锁（每个 DB 包的 TestMain 都在抢它），
	// 所以上限必须与 Main 同口径——用 30s 的拨号时限去抢会在并行跑包时偶发超时。
	pinCtx, cancelPin := context.WithTimeout(context.Background(), lockWaitTimeout)
	defer cancelPin()

	// holder 必须钉住一条连接：session 级 advisory lock 挂在连接上，走 *sql.DB
	// 池化后可能加锁与解锁落在不同 session（同 db/db.go:59-61 的教训）。
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close() //nolint:errcheck
	holder, err := db.Conn(pinCtx)
	if err != nil {
		t.Fatalf("pinning the lock holder: %v", err)
	}
	defer holder.Close() //nolint:errcheck
	if _, err := holder.ExecContext(pinCtx, `SELECT pg_advisory_lock($1)`, AdvisoryLockKey); err != nil {
		t.Fatalf("taking advisory lock %d on the holder: %v", AdvisoryLockKey, err)
	}
	defer func() {
		if _, err := holder.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, AdvisoryLockKey); err != nil {
			t.Errorf("releasing advisory lock %d: %v", AdvisoryLockKey, err)
		}
	}()

	// 亚秒级等待上限：Main 必须在它之后放弃并 return 1，而不是排 20 分钟。
	const lockWait = 300 * time.Millisecond
	t.Setenv(EnvDSN, dsn)
	t.Setenv(EnvLockWait, lockWait.String())

	// 捕获 stderr：Main 的拒绝理由走 os.Stderr，探针要断言带 guardPrefix。
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	origStderr := os.Stderr
	os.Stderr = w

	done := make(chan int, 1)
	go func() { done <- Main(nil) }()

	// 上限远大于 lockWait，但远小于 lockWaitTimeout(20m)：正常实现几百毫秒返回，
	// 未实现 EnvLockWait 时会在这里红，而不是把测试挂满 20 分钟。
	const probeBudget = 60 * time.Second
	var code int
	select {
	case code = <-done:
	case <-time.After(probeBudget):
		os.Stderr = origStderr
		w.Close() //nolint:errcheck
		t.Fatalf("Main(nil) 在 %s 内没有返回：%s=%q 没把加锁等待上限压到亚秒级（仍在用 %v）",
			probeBudget, EnvLockWait, lockWait, lockWaitTimeout)
	}
	os.Stderr = origStderr
	w.Close() //nolint:errcheck
	out, readErr := io.ReadAll(r)
	if readErr != nil {
		t.Fatalf("reading captured stderr: %v", readErr)
	}

	if code != 1 {
		t.Fatalf("Main(nil) 在锁被占用时返回 %d；Main 的拒绝码只能是 1（0=放行跑套件，2=panic）。stderr:\n%s", code, out)
	}
	if !strings.Contains(string(out), guardPrefix) {
		t.Fatalf("Main(nil) 的拒绝输出不带 %q 前缀，无法与其它崩溃区分：%q", guardPrefix, out)
	}
	if !strings.Contains(string(out), fmt.Sprint(AdvisoryLockKey)) {
		t.Fatalf("拒绝输出没有点名锁 key %d：%q", AdvisoryLockKey, out)
	}
}

// planGateRuns 是计划里两条定点跑本包的门禁命令的 -run 正则原文。本包不在包装
// 脚本的 GATE_PKGS（scripts/artex-wf.py:45）里，`go test ./...` 与工作流默认集都
// 不会跑到它，所以唯一定点跑本包的就是这两条；任何顶层 Test 不被其中任何一条
// 匹配，就等于护栏落在门禁之外——门禁全绿也什么都没证明。
//
// 两条都要列，是因为它们是两次独立调用：任务 01 的门禁（01.md:278/:289/:297）
// 认四个旧名字，任务 02 的门禁（02.md:437）认它新加的五个探针/解析名字。
// 只拿一条判会把另一条的用例误报成「门外」。
//
// 计划文档本身不归本包改：主 agent 若要调整门禁口径（例如放宽正则、把本包并入
// GATE_PKGS 或增删门禁命令），要先重取 01.md / 02.md 的切片再同步这里。
var planGateRuns = []string{
	// 任务 01：测试库隔离守卫内核。
	`^(TestDBName.*|TestResolveDSN.*|TestDSNFailsInsteadOfSkipping|TestMainRefusesToRunWithoutTestDatabase)$`,
	// 任务 02：本包新增的解析兜底断言与子进程自证。
	`^(TestResolveDSNAcceptsTestNameForFixture|TestResolveDSNRejectsProductionDBNameIsNotDBName|TestProbeSelf|TestRefusesMissingDSN|TestRefusesNonTestDatabase)$`,
}

// checkPlanGateCoversEveryTopLevelTest 防的是本轮复核发现的真问题：加锁失败用例
// 一度被写成独立顶层 TestMainRefusesWhenLockUnavailable，而两条门禁正则都不认它，
// 于是第三个可达出口在门禁口径下永远没被覆盖——修复的核心目标没落到验证路径上。
//
// 判据：解析本包的测试文件，取出所有顶层 TestXxx 函数名，逐个要求至少被一条门禁
// 正则匹配；不匹配即失败并点名。它不是 Test 开头，所以自己的名字不会出现在扫描
// 结果里；它自己被 TestMainRefusesToRunWithoutTestDatabase 以子测试形式调用，因而
// 在门禁之内。
func checkPlanGateCoversEveryTopLevelTest(t *testing.T) {
	t.Helper()

	gates := make([]*regexp.Regexp, 0, len(planGateRuns))
	for _, src := range planGateRuns {
		re, err := regexp.Compile(src)
		if err != nil {
			t.Fatalf("门禁正则 %q 编译失败：%v", src, err)
		}
		gates = append(gates, re)
	}
	covered := func(name string) bool {
		for _, re := range gates {
			if re.MatchString(name) {
				return true
			}
		}
		return false
	}

	// 不手写名单：名单会跟着改动漂移，而这条检查存在的理由就是名单不可信。
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) 取不到本文件路径")
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(self), "*_test.go"))
	if err != nil {
		t.Fatalf("枚举本包测试文件：%v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("%s 下没有 *_test.go", filepath.Dir(self))
	}

	fset := token.NewFileSet()
	var names []string
	for _, path := range matches {
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("解析 %s：%v", path, err)
		}
		for _, decl := range file.Decls {
			fn, isFunc := decl.(*ast.FuncDecl)
			if !isFunc || fn.Recv != nil || !fn.Name.IsExported() {
				continue
			}
			if !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			names = append(names, fn.Name.Name)
		}
	}
	if len(names) == 0 {
		t.Fatal("本包没有任何顶层 Test 函数：解析口径本身出错了")
	}

	var outside []string
	for _, name := range names {
		if !covered(name) {
			outside = append(outside, name)
		}
	}
	if len(outside) > 0 {
		t.Fatalf("这些顶层测试不被任何一条计划门禁 -run 正则匹配（01.md:278/:289/:297、02.md:437），门禁跑起来不会执行它们，其中的覆盖等于不存在：\n  %s\n"+
			"修法：把用例并进一个门禁认名字的顶层测试做子测试（t.Run），或改名到正则能匹配的形态；不要靠放宽门禁了事。门禁正则：\n  %s",
			strings.Join(outside, "\n  "), strings.Join(planGateRuns, "\n  "))
	}
}
