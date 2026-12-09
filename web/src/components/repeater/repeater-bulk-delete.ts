// 留档记录「删除…」对话框的范围判定。抽成纯函数是因为这里曾经出过事：三个单选框里只有第一个
// 受控（而且绑的是「有没有勾选」而不是实际选项），后两个既没有 checked 也没有 defaultChecked；
// 打开对话框时又无条件兜底成「清空这个任务的留档」——于是「没勾选、没填编号、标签页有归属任务」
// 时界面上一个选中项都看不到，「确认删除」却可点，一点就把该任务的留档全部物理删除且不可恢复。

export type BulkChoice = "selected" | "range" | "task";

// 三种批量范围各自的前提：勾选了才有「选中」，填了编号才有「区间」，有归属任务才有「清空任务」。
export function bulkChoiceAvailable(
  choice: BulkChoice | null,
  checkedCount: number,
  idFilter: string,
  taskId?: string,
): boolean {
  if (choice === "selected") return checkedCount > 0;
  if (choice === "range") return Boolean(idFilter.trim());
  if (choice === "task") return Boolean(taskId);
  return false;
}

// 打开对话框时的默认选项：只在「勾选」「编号区间」两档里挑第一个可用的，都不满足就是 null（不选、
// 确认按钮禁用）。「清空这个任务的留档」是最不可恢复的一档，绝不默认选中——必须由人显式点选。
export function initialBulkChoice(checkedCount: number, idFilter: string, taskId?: string): BulkChoice | null {
  for (const choice of ["selected", "range"] as const) {
    if (bulkChoiceAvailable(choice, checkedCount, idFilter, taskId)) return choice;
  }
  return null;
}

// 「清空这个任务的留档」是最不可恢复的一档：要再手输一遍任务号才放行。输入去空白后必须与
// 当前归属任务完全一致（数字形状比较，避免 #12 与 12 的差异）。
export function taskWipeConfirmed(taskId: string | undefined, typed: string): boolean {
  if (!taskId) return false;
  return typed.trim().replace(/^#/, "") === taskId.trim().replace(/^#/, "");
}

// 确认按钮能不能点：选中了范围、这一档的前提成立，且「清空任务」还额外过了手输任务号。
export function bulkDeleteReady(
  choice: BulkChoice | null,
  checkedCount: number,
  idFilter: string,
  taskId: string | undefined,
  typedTaskId: string,
): boolean {
  if (!bulkChoiceAvailable(choice, checkedCount, idFilter, taskId)) return false;
  if (choice === "task") return taskWipeConfirmed(taskId, typedTaskId);
  return true;
}
