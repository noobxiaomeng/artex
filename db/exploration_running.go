package db

// RunningIntents 列出本探索里正在执行的意图（state='running'），按编号升序。
// 领取侧的去重规则（SRC 作战模式：同一个 URL 不并发、分诊在跑时不领别的）要看「现在谁在跑」。
func (s *ExplorationStore) RunningIntents() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='running'
ORDER BY id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}
