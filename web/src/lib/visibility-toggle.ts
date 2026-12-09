// 可见性勾选的本地状态推进。
// 后端 /visibility/toggle 是「显式 set」而不是翻转：请求发出前必须先把本地状态写下去，
// 否则连点同一格两次会用同一个旧值各发一次，两次只落地一次。
export function withVisibility<T extends string | number>(ids: readonly T[], id: T, visible: boolean): T[] {
  if (!visible) {
    return ids.filter((existing) => existing !== id);
  }
  return ids.includes(id) ? [...ids] : [...ids, id];
}

// 在途键：同一资源下不同 agent 互不阻塞，同一格在途时连点直接丢弃。
// 用 JSON 数组而不是 `:` 拼接——skill 名与 agent id 都可能自带冒号，
// `1:2:x` 会被当成资源 12 的 `x`（前缀串味），这里编码后不会有歧义。
export function visibilityKey(...parts: Array<string | number>): string {
  return JSON.stringify(parts);
}

// 重拉回来的服务端列表只覆盖「没有在途请求」的格子：在途格子的乐观值要留到它自己的回包落地，
// 否则同资源下另一个 agent 的刷新会把刚点的这一格盖回旧值。
export function mergeVisibility<T extends string | number>(
  serverIds: readonly T[],
  localIds: readonly T[],
  pendingIds: readonly T[],
): T[] {
  const pending = new Set(pendingIds);
  const out = serverIds.filter((id) => !pending.has(id));
  for (const id of localIds) {
    if (pending.has(id) && !out.includes(id)) out.push(id);
  }
  return out;
}

// 同一资源（skill 名 / server id）下还在途的 agent id。
// 键是 visibilityKey 编出来的 JSON 数组，这里解出来比对，不做字符串前缀匹配。
export function pendingIdsFor(pendingKeys: Iterable<string>, resource: string | number): string[] {
  const out: string[] = [];
  for (const key of pendingKeys) {
    let parts: unknown;
    try {
      parts = JSON.parse(key);
    } catch {
      continue;
    }
    if (!Array.isArray(parts) || parts.length !== 2) continue;
    if (parts[0] !== resource) continue;
    out.push(String(parts[1]));
  }
  return out;
}

// 点一下可见性格子该做什么：在途就丢弃；否则 next 取反（发给后端的就是 next，后端是显式 set），
// 乐观值同步写成 next。
export function planVisibilityToggle<T extends string | number>(
  ids: readonly T[],
  id: T,
  pending: boolean,
): { skip: boolean; previous: boolean; next: boolean; optimistic: T[] } {
  const previous = ids.includes(id);
  const next = !previous;
  if (pending) {
    return { skip: true, previous, next, optimistic: [...ids] };
  }
  return { skip: false, previous, next, optimistic: withVisibility(ids, id, next) };
}

// 在途集合的增删（不改传进来的 Set）。
export function withPendingKey(keys: ReadonlySet<string>, key: string, pending: boolean): Set<string> {
  const out = new Set(keys);
  if (pending) out.add(key);
  else out.delete(key);
  return out;
}

// 一次乐观写失败后该回滚成什么：只有当前值仍停在这回写的值上才翻回去。
// 连点两次且两次都失败时，第一次的回滚不能把第二次已经改好的值再翻一遍。
export function rollbackSetting(current: boolean, attempted: boolean): boolean {
  return current === attempted ? !attempted : current;
}
