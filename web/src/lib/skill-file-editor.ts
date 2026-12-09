// skills 页编辑器的纯函数层：选中文件的比对、读文件回包是否还能落地。
// 无 React、无网络；node 测试直接加载。

/** 编辑器当前选中的目标：skill 名 + 相对路径（path 为 null 表示选的是 skill 本身，不是文件）。 */
export interface SkillFileTarget {
  skill: string;
  path: string | null;
}

/**
 * 当前选中与发起时的目标是不是同一个文件。
 *
 * saveFile / 读文件的回包都是异步的：用户在等待期间切到别的文件后，旧回包落地会把 A 的内容
 * 写进 B 的编辑框，接着保存就把 A 写进 B。写之前用它比对，不一致就放弃这次写。
 */
export function sameSkillFile(current: SkillFileTarget | null | undefined, target: SkillFileTarget): boolean {
  if (!current) return false;
  return current.skill === target.skill && current.path === target.path;
}

/**
 * 保存闸门：只有「编辑框里的内容属于当前选中的这个文件」、且不在读文件的加载窗口里，才允许写。
 *
 * owner 是缓冲区内容的来源文件（加载成功时记下，切文件时立刻清空）。用户切走后 owner 与
 * selected 不一致（或 owner 为空），这时缓冲区里仍是上一个文件的内容——允许保存就会把它
 * 写进当前文件。加载窗口内同理：新内容还没落地，写出去的是上一份。
 */
export function skillFileSaveAllowed(
  owner: SkillFileTarget | null,
  selected: SkillFileTarget | null,
  loading: boolean,
): boolean {
  if (loading || !selected || selected.path === null) return false;
  return sameSkillFile(owner, selected);
}

/**
 * 读文件请求的序号守卫：只有「最新一次请求」的回包能落地。
 * 返回一个对象，next() 每次发起请求时取一个号，isCurrent(t) 判断回包是否还该采用。
 * （当前页面用的是 effect 里的 alive 标志；这个工具留给需要在同一 effect 内发多次请求的场景。）
 */
export function createRequestTicket() {
  let seq = 0;
  return {
    next: (): number => ++seq,
    isCurrent: (ticket: number): boolean => ticket === seq,
  };
}
