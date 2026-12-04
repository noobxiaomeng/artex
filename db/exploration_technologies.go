package db

// TechnologiesByNode 取锚定到某个节点（意图 / 事实）的资产上的指纹（assets.technologies）：去掉首尾
// 空白和空项，大小写与版本号原样保留（怎么归成产品名由调用方定）；出现它的资产多的排前面、同数按
// 字母序。limit ≤ 0 表示不限制。没有返回空切片。
func (s *ExplorationStore) TechnologiesByNode(nodeID int64, limit int) ([]string, error) {
	// LIMIT NULL 即不限制。
	var lim any
	if limit > 0 {
		lim = limit
	}
	rows, err := s.db.Query(`SELECT btrim(v) AS technology, count(*) AS assets
		FROM exploration_anchors ea
		JOIN assets a ON a.id = ea.asset_id
		CROSS JOIN LATERAL unnest(a.technologies) AS v
		WHERE ea.node_id = $1 AND btrim(v) <> ''
		GROUP BY 1
		ORDER BY 2 DESC, 1
		LIMIT $2`, nodeID, lim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var technology string
		if err := rows.Scan(&technology, new(int)); err != nil {
			return nil, err
		}
		out = append(out, technology)
	}
	return out, rows.Err()
}
