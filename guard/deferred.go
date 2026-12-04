package guard

import (
	"encoding/json"
	"errors"
)

// DeferredToolWrapper 是 SDK 的延迟工具包装器名，必须与 tool.ExecuteExtraToolName
// （.custom/norma/tool/deferred.go:24）逐字相同——由 guard/deferred_test.go 的一条
// 断言钉住。生产文件不 import SDK 的 tool 包：guard 只依赖 intercept + norma/hook。
const DeferredToolWrapper = "ExecuteExtraTool"

var (
	// ErrDeferredToolNameRequired：包装里没有内层工具名。SDK 对空名报 unknown tool，
	// 钩子先在这里拦，免得白跑一轮拦截判定。
	ErrDeferredToolNameRequired = errors.New("ExecuteExtraTool: tool_name 缺失或为空")
	// ErrDeferredSelfReference：包装器调用自己。SDK 把包装器也注册进了 registry
	// （agentcore/agentcore.go:326-333），放行会无限递归；钩子是唯一拦截点。
	ErrDeferredSelfReference = errors.New("ExecuteExtraTool: tool_name 不能是 ExecuteExtraTool 自身")
)

// UnwrapDeferred 拆出 ExecuteExtraTool 的入参 {"tool_name","params"}。
// 判定顺序与 SDK（.custom/norma/tool/deferred.go:243-268）逐条对齐，不要"改好一点"：
// 反序列化错误原样返回；空名判 == ""（不 TrimSpace，空白名留给 SDK 报 unknown tool）；
// 自指拒绝；params 只判 len == 0（缺省补 "{}"，显式 null 原样保留）；其它字段忽略。
func UnwrapDeferred(input []byte) (toolName string, params json.RawMessage, err error) {
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "", nil, err
	}
	if in.ToolName == "" {
		return "", nil, ErrDeferredToolNameRequired
	}
	if in.ToolName == DeferredToolWrapper {
		return "", nil, ErrDeferredSelfReference
	}
	if len(in.Params) == 0 {
		in.Params = json.RawMessage(`{}`)
	}
	return in.ToolName, in.Params, nil
}
