// 报文搜索的命中计数（http-code-block 的搜索条用）。
// 抽成独立模块是为了能被 node --test 直接调用：组件里原来那份实现会在
// 「最后一次命中贴末尾 / needle 比报文长 / 零命中」这几条路径上落到循环外，
// 没有 return，调用方拿到 undefined，界面显示空白的「 处命中」。

export function countMatches(value: string, query: string): number {
  const needle = query.trim().toLowerCase();
  if (!needle) return 0;
  const haystack = value.toLowerCase();
  let count = 0;
  let cursor = 0;
  while (cursor <= haystack.length - needle.length) {
    const index = haystack.indexOf(needle, cursor);
    if (index < 0) return count;
    count += 1;
    cursor = index + needle.length;
  }
  // 循环自然退出（最后一次命中贴着末尾、needle 比报文长、或零命中）也要给出计数。
  return count;
}
