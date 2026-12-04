package taskprofile

// StartBlocked 判断一个任务是否因为「初始范围为空」而不该启动。
//
// 规则只有一条：档位要求初始范围（RequireInitialScope）且**执行侧能判定的**初始范围行
// 一条都没有。只吃 *Definition + 一个计数，不依赖 db / server，与 Definition 同包。
//
// 通用与 SRC 档 require_initial_scope=false，空范围照常启动；红队档为 true，
// 空范围不启动（设计 §10.8）。def==nil（老任务/未挂档位）一律不拦。
//
// **计数必须是 JudgeableInitialScopeRows 的结果，不是 len(rows)**（安全复核问题 3）：
// company / icp / keyword 行都能让行数变成 1，但执行侧的 intercept.ScopeRowsFromTaskScope
// 把 company 行整条丢弃、icp 行保留却永不命中、keyword 行只放宽不限主机，于是 ScopeMatcher
// 落到 ScopeUnknown，而 guard 对 Unknown 一律放行——一条 company 行就足以让红队任务启动，
// 之后对任意公网主机都不触发 out_of_scope_action=ask。空范围闸门在这里等于没有。
func StartBlocked(def *Definition, judgeableInitialScopeRows int) bool {
	return def != nil && def.Scope.RequireInitialScope && judgeableInitialScopeRows == 0
}

// JudgeableScopeRow 是判定「这条初始范围行能不能判主机/网段」所需的最小字段集。
// 形状与 db.TaskScope 的可判定字段一致，但**不 import db**（db 已 import 本包，反向会成环），
// 由调用方（server 的 startPrecheck）把 db.TaskScope 逐字段搬过来。
type JudgeableScopeRow struct {
	Kind      string
	Domain    string
	Net       string
	Value     string
	CompanyID *int64
	Source    string
}

// IsJudgeable 报告这条行是否具备「判定一个主机/网段在不在范围内」的能力。
//
// 只有 root_domain / subdomain（带 Domain）与 ip / cidr（带 Net）算。company / icp 对
// 单个主机串没有判定能力，keyword 只放宽不收紧（没有它也不改变 Unknown/Out 的结论），
// 三者都不算——与 intercept.ScopeMatcher.hasJudgeableRows 同一口径。
//
// source=="pending"（待授权条目）同样不算：它不参与执行侧判定（intercept.
// ScopeRowsFromTaskScope 丢弃），数进来就等于「登记了待授权条目 ⇒ 有范围」。
func (r JudgeableScopeRow) IsJudgeable() bool {
	if r.Source == "pending" {
		return false
	}
	switch r.Kind {
	case "root_domain", "subdomain":
		return r.Domain != ""
	case "ip", "cidr":
		return r.Net != ""
	}
	return false
}

// CountJudgeableInitialScopeRows 数一组初始范围行里可判定的条数（空范围闸门的唯一计数口径）。
func CountJudgeableInitialScopeRows(rows []JudgeableScopeRow) int {
	n := 0
	for _, r := range rows {
		if r.IsJudgeable() {
			n++
		}
	}
	return n
}
