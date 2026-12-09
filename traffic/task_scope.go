package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// TaskScope is the server-owned visibility of one model run: the tasks it is
// bound to. Hosts only make pre-attribution legacy rows visible; rows owned by
// another task never fall back into scope merely because they target the same
// host.
type TaskScope struct {
	TaskIDs []string
	Hosts   []string
}

type taskScopeKey struct{}

func WithTaskScope(ctx context.Context, scope TaskScope) context.Context {
	return context.WithValue(ctx, taskScopeKey{}, scope)
}

func taskScopeFrom(ctx context.Context) (TaskScope, bool) {
	if ctx == nil {
		return TaskScope{}, false
	}
	scope, ok := ctx.Value(taskScopeKey{}).(TaskScope)
	return scope, ok && len(scope.TaskIDs) > 0
}

func questionMarks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// ownedCondition matches rows owned by one of owners, on a table with the
// sandbox_scope / sandbox_owner_id columns. The returned args follow the condition.
func ownedCondition(owners []string) (string, []any) {
	if len(owners) == 0 {
		return "", nil
	}
	args := make([]any, 0, len(owners))
	for _, owner := range owners {
		args = append(args, owner)
	}
	return "(sandbox_scope='task' AND sandbox_owner_id IN (" + questionMarks(len(owners)) + "))", args
}

// taskOwnerCondition narrows DNS / NetFlow queries to rows owned by the given
// tasks: the list when the run is bound to several, otherwise the single task ID.
func taskOwnerCondition(taskID string, taskIDs []string) (string, []any) {
	owners := taskIDs
	if len(owners) == 0 {
		if taskID = strings.TrimSpace(taskID); taskID == "" {
			return "", nil
		}
		owners = []string{taskID}
	}
	return ownedCondition(owners)
}

// ownerScopeClause is the HTTP search scope: exchanges owned by the scope's
// tasks, plus unowned pre-attribution rows on the scope's hosts.
func ownerScopeClause(owners, hosts []string) (string, []any) {
	owned, args := ownedCondition(owners)
	if owned == "" {
		return "", nil
	}
	cond, hostArgs := hostScopeClause(hosts)
	if cond == "" {
		return owned, args
	}
	return "(" + owned + " OR (COALESCE(sandbox_owner_id,'')='' AND " + cond + "))", append(args, hostArgs...)
}

func legacyHostCondition(hosts []string) (string, []any) {
	cond, args := aliasedHostScopeClause("e", hosts)
	if cond == "" {
		return "0", nil
	}
	return cond, args
}

func exchangeVisible(scope TaskScope, ownerScope, ownerID string, legacyVisible bool) bool {
	if ownerScope == "task" && slices.Contains(scope.TaskIDs, ownerID) {
		return true
	}
	return ownerID == "" && legacyVisible
}

func (t *Traffic) exchangeVisible(ctx context.Context, scope TaskScope, id string) error {
	var ownerScope, ownerID string
	cond, args := legacyHostCondition(scope.Hosts)
	query := `SELECT COALESCE(e.sandbox_scope,''),COALESCE(e.sandbox_owner_id,''),EXISTS(SELECT 1 WHERE ` + cond + `) FROM exchanges e WHERE e.id=?`
	args = append(args, id)
	var legacyVisible bool
	err := t.db.QueryRowContext(ctx, query, args...).Scan(&ownerScope, &ownerID, &legacyVisible)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("流量记录不存在")
	}
	if err != nil {
		return fmt.Errorf("读取流量归属失败: %w", err)
	}
	if exchangeVisible(scope, ownerScope, ownerID, legacyVisible) {
		return nil
	}
	return fmt.Errorf("无权读取其它任务或任务范围外的流量")
}

func (t *Traffic) blobVisible(ctx context.Context, scope TaskScope, hash string) error {
	cond, args := legacyHostCondition(scope.Hosts)
	query := `SELECT COALESCE(e.sandbox_scope,''),COALESCE(e.sandbox_owner_id,''),EXISTS(SELECT 1 WHERE ` + cond + `)
FROM blob_refs br JOIN exchanges e ON e.id=br.exchange_id WHERE br.hash=?`
	args = append(args, hash)
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("读取 blob 归属失败: %w", err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		found = true
		var ownerScope, ownerID string
		var legacyVisible bool
		if err := rows.Scan(&ownerScope, &ownerID, &legacyVisible); err != nil {
			return fmt.Errorf("读取 blob 归属失败: %w", err)
		}
		if exchangeVisible(scope, ownerScope, ownerID, legacyVisible) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("读取 blob 归属失败: %w", err)
	}
	if !found {
		return fmt.Errorf("blob 不存在或没有流量归属")
	}
	return fmt.Errorf("无权读取其它任务或任务范围外的 blob")
}
