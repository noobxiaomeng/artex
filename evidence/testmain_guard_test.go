package evidence

import (
	"testing"

	"github.com/Autumn-27/artex/internal/dbtest"
)

// TestMain 接的是 dbtest.Main，而不是「DSN 为空就跑 m.Run()」的老写法。
// 两条都靠子进程观测：老写法在 -test.run=^$ 下退出 0，接线后退出 1。
func TestEvidenceTestMainStopsSuiteWithoutDSN(t *testing.T) { dbtest.ProveMainStopsSuiteWithoutDSN(t) }

func TestEvidenceTestMainRefusesNonTestDatabase(t *testing.T) {
	dbtest.ProveMainRefusesNonTestDatabase(t)
}
