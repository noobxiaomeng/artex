package agent

import (
	"context"

	"github.com/Autumn-27/norma/harness"
	actool "github.com/Autumn-27/norma/tool"
)

// WithDomainTools attaches the concrete domain-tool instances for one run.
// Tool assembly happens after the caller has built its task ToolSet, so DB-bound
// tools can keep that run's exploration store, task id and callbacks.
func WithDomainTools(ctx context.Context, tools []actool.CoreTool) context.Context {
	reg := make(map[string]actool.CoreTool, len(tools))
	for _, t := range tools {
		if t != nil {
			reg[t.Name()] = t
		}
	}
	return context.WithValue(ctx, domainToolRegistryKey{}, reg)
}

// DomainToolsFrom returns the immutable per-run domain-tool registry. The map
// is owned by the context and callers must treat it as read-only.
func DomainToolsFrom(ctx context.Context) map[string]actool.CoreTool {
	if reg, ok := ctx.Value(domainToolRegistryKey{}).(map[string]actool.CoreTool); ok {
		return reg
	}
	return nil
}

// DomainToolsOr returns the per-run registry when one was explicitly attached,
// including an empty registry. Only callers without a run registry use fallback.
func DomainToolsOr(ctx context.Context, fallback map[string]actool.CoreTool) map[string]actool.CoreTool {
	if reg := DomainToolsFrom(ctx); reg != nil {
		return reg
	}
	return fallback
}

// WithTaskHooks carries the task's existing Guard hook runner into an agent
// entry point that does not otherwise accept a Guard parameter.
func WithTaskHooks(ctx context.Context, hooks harness.HookRunner) context.Context {
	if hooks == nil {
		return ctx
	}
	return context.WithValue(ctx, taskHooksKey{}, hooks)
}

// TaskHooksFrom returns hooks attached by the task runtime, or nil for callers
// such as offline tools and ordinary chat sessions.
func TaskHooksFrom(ctx context.Context) harness.HookRunner {
	if hooks, ok := ctx.Value(taskHooksKey{}).(harness.HookRunner); ok {
		return hooks
	}
	return nil
}

type domainToolRegistryKey struct{}
type taskHooksKey struct{}
