// 用量趋势图的堆叠口径。
//
// input_tokens 是「毛输入」——按 llm/anthropic.go 的 norm()，它已经把 cache_read /
// cache_creation 折进去了（OpenAI prompt_tokens 语义）。趋势图三根 Bar 共用 stackId="1"
// 直接堆毛输入 + 输出 + 缓存读，柱高 = 毛输入 + 缓存 + 输出，缓存被算了两次（缓存占比高时
// 接近两倍）；而同一张卡片左侧把「输入(未命中)」定义成 input − cacheRead、合计是 input + output，
// 两处口径正好相反。
//
// 落成净输入后：净输入 + 缓存读 + 输出 = 毛输入 + 输出，与左侧合计一致。
export function netInputTokens(input: number, cacheRead: number): number {
  // 夹具或历史数据里偶尔 cacheRead > input（口径混用），别让柱子出现负高度。
  return Math.max(0, input - cacheRead);
}
