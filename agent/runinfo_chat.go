package agent

import (
	"context"
	"strconv"

	"github.com/Autumn-27/artex/internal/sandbox"
)

func chatRunInfo(ctx context.Context, sessionID, workDir string) RunInfo {
	info := RunInfo{SessionID: sessionID, WorkDir: workDir}
	target, ok := sandbox.TargetFrom(ctx)
	if !ok || target.Scope != sandbox.ScopeTask {
		return info
	}
	info.TaskID, _ = strconv.ParseInt(target.OwnerID, 10, 64)
	return info
}
