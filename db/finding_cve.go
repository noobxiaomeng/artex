package db

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/vulnintel"
)

// 发现的关联 CVE 与「在野利用」标记（路线 3.8 的 a 档）。编号落在 findings.cve；标记不落行——每次读的时候按离线漏洞库
// 现查，CISA 的目录更新了，界面上跟着变。

// findingCVECols 是各处发现查询列清单末尾的三列：关联的 CVE 编号、它在不在 CISA 的在野利用目录里（KEV）、收录日期。
// 两列 KEV 按主键关联，每行至多一次索引查找；没填编号、或库里没有这条 CVE，就是 false / 空串。
const findingCVECols = `COALESCE(f.cve, ''),
	COALESCE((SELECT k.kev FROM vulnintel.cves k WHERE k.id = f.cve), false),
	COALESCE((SELECT k.kev_added FROM vulnintel.cves k WHERE k.id = f.cve), '')`

// findingKEVTx 在登记漏洞的同一个事务里读这条 CVE 的在野利用标记。编号为空就是没有标记。
func findingKEVTx(tx *sql.Tx, cve string) (kev bool, added string, err error) {
	if cve == "" {
		return false, "", nil
	}
	err = tx.QueryRow(`SELECT kev, COALESCE(kev_added, '') FROM vulnintel.cves WHERE id = $1`, cve).Scan(&kev, &added)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	return kev, added, err
}

// normalizeFindingCVE 规范要存到发现上的 CVE 编号（没给当空串）；形态不对的报错——整笔拒绝，不悄悄丢掉编号：
// 丢了模型会以为关联上了。
func normalizeFindingCVE(cve string) (string, error) {
	id, err := vulnintel.ParseCVEID(cve)
	if err != nil {
		return "", fmt.Errorf("findings.cve: %w", err)
	}
	return id, nil
}
