package server

import (
	"testing"

	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestMain 接的是 dbtest.Main，而不是「连不上就跑」的老写法。两条都靠子进程观测：
// TestMain 若回退成 os.Exit(m.Run())，清空 DSN 或指错库时子进程都会退出 0。
func TestServerTestMainStopsSuiteWithoutDSN(t *testing.T) { dbtest.ProveMainStopsSuiteWithoutDSN(t) }

func TestServerTestMainRefusesNonTestDatabase(t *testing.T) {
	dbtest.ProveMainRefusesNonTestDatabase(t)
}
