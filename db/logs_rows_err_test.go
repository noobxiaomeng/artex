package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"
)

// errRowsDriver 是一个只活在测试进程里的假驱动：先成功吐一行，再在 Next 里报错，
// 模拟「驱动中途出错」——正是 rows.Next() 为 false 但 rows.Err() 非 nil 的那种截断。
// 用真实 PG 造不出这一格（连接断了是查询期错误，不是迭代期错误）。
type errRowsDriver struct{}

func (errRowsDriver) Open(string) (driver.Conn, error) { return errRowsConn{}, nil }

type errRowsConn struct{}

func (errRowsConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not supported") }
func (errRowsConn) Close() error                        { return nil }
func (errRowsConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

func (errRowsConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &errRows{}, nil
}

type errRows struct{ sent bool }

func (*errRows) Columns() []string { return []string{"id", "created_at", "level", "tag", "text"} }
func (*errRows) Close() error      { return nil }

func (r *errRows) Next(dest []driver.Value) error {
	if !r.sent {
		r.sent = true
		dest[0] = int64(1)
		dest[1] = time.Unix(0, 0)
		dest[2] = "info"
		dest[3] = "tag"
		dest[4] = "text"
		return nil
	}
	return errors.New("boom: connection reset mid-stream")
}

func init() { sql.Register("b20-err-rows", errRowsDriver{}) }

// TestLogQueriesPropagateRowsErr 盯的是「驱动迭代中途报错被当成正常结束」这一格：
// RecentLogs / ListLogsBefore 收尾必须 return out, rows.Err()，否则 /api/logs/history
// 会拿截断的 items + has_more=false 回 200。
func TestLogQueriesPropagateRowsErr(t *testing.T) {
	sqlDB, err := sql.Open("b20-err-rows", "")
	if err != nil {
		t.Fatalf("open fake driver: %v", err)
	}
	defer sqlDB.Close()
	d := &DB{sqlDB}

	if _, err := d.RecentLogs(10); err == nil || !strings.Contains(err.Error(), "mid-stream") {
		t.Fatalf("RecentLogs error = %v, want the driver's iteration error", err)
	}
	if _, err := d.ListLogsBefore(100, 10); err == nil || !strings.Contains(err.Error(), "mid-stream") {
		t.Fatalf("ListLogsBefore error = %v, want the driver's iteration error", err)
	}
}
