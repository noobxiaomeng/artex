package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestDSNInTestBinaryIgnoresConfigFile 盯 db.DSN() 在测试二进制里的回退面：测试只认
// 环境变量 ARTEX_PG_DSN，配置文件一个字节都不读。没有这道闸，任何测试改写 db.DSN()
// 就能绕过 dbtest 的库名校验连上生产库（internal/dbtest/prove.go 的 ARTEX_CONFIG 只
// 封住「TestMain 接错线」这一条路，封不住正常测试体里的直连）。
//
// 判据不是「返回了错误」而是「错误里没有配置文件那侧的连接串」：把一份写着生产库名的
// 配置放在 ARTEX_CONFIG 指向的位置，返回的 DSN 若含它，说明闸没拦住。
func TestDSNInTestBinaryIgnoresConfigFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := `{"database":{"host":"127.0.0.1","port":5433,"user":"artex","password":"prod-password-marker","dbname":"artex"}}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv(dbtest.EnvDSN, "")

	dsn, source, err := DSN()
	if err != nil {
		if strings.Contains(err.Error(), "prod-password-marker") {
			t.Fatalf("错误消息里带出了配置文件的连接串（说明读过它）：%v", err)
		}
		return
	}
	if strings.Contains(dsn, "prod-password-marker") || strings.Contains(dsn, cfgPath) {
		t.Fatalf("测试二进制里 db.DSN() 读了配置文件：dsn=%q source=%q err=%v", dsn, source, err)
	}
	t.Fatalf("测试二进制里没有 %s 时 db.DSN() 必须报错，got dsn=%q source=%q", dbtest.EnvDSN, dsn, source)
}

// TestDSNInTestBinaryReadsEnv 测试二进制里环境变量照旧生效（闸只堵配置回退，不堵环境变量）。
func TestDSNInTestBinaryReadsEnv(t *testing.T) {
	want := "postgres://guard:marker@127.0.0.1:5433/artex_test?sslmode=disable"
	t.Setenv(dbtest.EnvDSN, want)
	dsn, _, err := DSN()
	if err != nil || dsn != want {
		t.Fatalf("db.DSN() = %q err=%v，want %q", dsn, err, want)
	}
}
