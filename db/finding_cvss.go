package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/cvss4"
)

var ErrInvalidCVSS4Vector = errors.New("CVSS 4.0 向量无效")

// SetFindingCVSS4 validates and scores the supplied vector server-side, then
// atomically updates the standalone finding and its exploration-node payload.
// An empty vector explicitly clears the assessment.
func (d *DB) SetFindingCVSS4(ctx context.Context, id int64, vector string) (int64, error) {
	vector = strings.TrimSpace(vector)
	var result *cvss4.Result
	if vector != "" {
		calculated, err := cvss4.ParseAndScore(vector)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrInvalidCVSS4Vector, err)
		}
		result = &calculated
	}

	var score any
	var nomenclature string
	if result != nil {
		vector = result.Vector
		score = result.Score
		nomenclature = result.Nomenclature
	}
	var updated int64
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		// Serialize with report saves and archive/export snapshots. Changing or
		// clearing the assessment invalidates reports made from the old version.
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		var nodeID sql.NullInt64
		err := tx.QueryRowContext(ctx, `UPDATE findings
			SET cvss4_vector=$1, cvss4_score=$2, cvss4_nomenclature=$3,
				evidence_version=evidence_version + CASE
					WHEN ROW(cvss4_vector,cvss4_score,cvss4_nomenclature)
					IS DISTINCT FROM ROW($1::text,$2::numeric,$3::text) THEN 1 ELSE 0 END
			WHERE id=$4 RETURNING node_id`, vector, score, nomenclature, id).Scan(&nodeID)
		if err != nil {
			return err
		}
		if nodeID.Valid {
			if result == nil {
				_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes
					SET payload = payload - 'cvss4_vector' - 'cvss4_score' - 'cvss4_nomenclature'
					WHERE id=$1`, nodeID.Int64)
			} else {
				_, err = tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload =
					jsonb_set(jsonb_set(jsonb_set(payload, '{cvss4_vector}', to_jsonb($2::text), true),
					'{cvss4_score}', to_jsonb($3::numeric), true),
					'{cvss4_nomenclature}', to_jsonb($4::text), true)
					WHERE id=$1`, nodeID.Int64, result.Vector, result.Score, result.Nomenclature)
			}
			if err != nil {
				return err
			}
		}
		updated = 1
		return nil
	})
	if err != nil {
		return 0, err
	}
	return updated, nil
}
