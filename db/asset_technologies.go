package db

// TechnologiesByTask 取一个任务名下全部资产上的指纹（assets.technologies；资产按地址合并，几个任务共用的资产
// 每个任务都算）：去掉首尾空白和空项，大小写与版本号原样保留（怎么归成产品名由调用方定）；出现它的资产多的
// 排前面、同数按字母序。limit ≤ 0 表示不限制。没有返回空切片。
func (s *AssetStore) TechnologiesByTask(taskID int64, limit int) ([]string, error) {
	// LIMIT NULL 即不限制。
	var lim any
	if limit > 0 {
		lim = limit
	}
	rows, err := s.db.Query(`SELECT btrim(v) AS technology, count(*) AS assets
		FROM assets a
		CROSS JOIN LATERAL unnest(a.technologies) AS v
		WHERE $1 = ANY(a.task_ids) AND btrim(v) <> ''
		GROUP BY 1
		ORDER BY 2 DESC, 1
		LIMIT $2`, taskID, lim)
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
