// 交付编辑对话框的起稿时机：只在「这次打开会话」的第一次（或打开时数据还没到、之后到了）从服务端
// 现状起稿，同一打开会话里父组件 reload 带来的新对象不再重起稿——否则用户刚编辑的复现内容会被
// 还原成服务端现状（第二步写失败后 reload 时就是这条路径）。无 React、无网络；node 测试直接加载。

export interface DraftInitState {
  /** 上一次判断时对话框是否已经打开（打开会话进行中）。 */
  open: boolean;
  /** 这次打开会话里是否已经用服务端数据起过稿。 */
  hadData: boolean;
}

export const EMPTY_DRAFT_INIT: DraftInitState = { open: false, hadData: false };

/**
 * 这一次渲染是否该从服务端现状起稿。
 *
 * - 对话框关着：不起稿（调用方应把状态重置成 EMPTY_DRAFT_INIT）。
 * - open 由 false→true：起稿。
 * - 打开时数据还没到（data / reproduction 都是空），之后数据到了：补一次起稿。
 * - 已经起过稿、同一打开会话内数据对象换了引用（reload）：不再起稿，保住用户正在编辑的内容。
 */
export function shouldInitDraft(prev: DraftInitState, open: boolean, hasData: boolean): boolean {
  if (!open) return false;
  if (!prev.open) return true;
  return !prev.hadData && hasData;
}
