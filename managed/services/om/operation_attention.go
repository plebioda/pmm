// Copyright (C) 2023 Percona LLC
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package om

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lib/pq"
	"gopkg.in/reform.v1"
)

// Attention reasons this epic raises or registers; later epics raise their own through the same API.
const (
	AttentionDrift              = "drift"
	AttentionIdentityMismatch   = "identity_mismatch"
	AttentionOperationFailed    = "operation_failed"
	AttentionCredentialsInvalid = "credentials_invalid"
	AttentionMaintenance        = "maintenance"
	AttentionContributorFailed  = "contributor_failed"
)

// maintenanceDetail is the maintenance attention row's detail payload, naming the human reason and the
// operation that holds the cluster under maintenance.
type maintenanceDetail struct {
	Reason      string `json:"reason"`
	OperationID string `json:"operation_id"`
}

// clusterUnderMaintenance reads a cluster's active maintenance row, returning its human reason, holding
// operation, and whether one is present; no consumer sets the row this epic.
func clusterUnderMaintenance(q *reform.Querier, clusterID string) (string, string, bool, error) {
	var detail []byte
	err := q.QueryRow(
		"SELECT detail FROM om_attention WHERE cluster_id = $1 AND reason = $2 AND resolved_at IS NULL "+
			"ORDER BY observed_at DESC LIMIT 1",
		clusterID, AttentionMaintenance).Scan(&detail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("failed to read maintenance attention: %w", err)
	}
	parsed := maintenanceDetail{}
	if len(detail) > 0 {
		err = json.Unmarshal(detail, &parsed)
		if err != nil {
			return "", "", false, fmt.Errorf("failed to parse maintenance detail: %w", err)
		}
	}
	return parsed.Reason, parsed.OperationID, true, nil
}

// AttentionBlock names the active attention row that blocks a kind from entering running.
type AttentionBlock struct {
	Reason    string
	SubjectID string
	Path      string
}

// checkAttentionGate returns the first active (resolved_at IS NULL) attention row that blocks the
// kind under its policy for a cluster and its locked subjects, or ok=false when nothing blocks.
func checkAttentionGate(q *reform.Querier, policy AttentionPolicy, clusterID string, lockedSubjects []string) (AttentionBlock, bool, error) {
	if policy.ExemptAll {
		return AttentionBlock{}, false, nil
	}
	subjects := append([]string{clusterID}, lockedSubjects...)
	rows, err := q.Query(
		"SELECT reason, subject_id, path FROM om_attention "+
			"WHERE cluster_id = $1 AND resolved_at IS NULL AND subject_id = ANY($2::uuid[])",
		clusterID, pq.Array(subjects))
	if err != nil {
		return AttentionBlock{}, false, fmt.Errorf("failed to read attention: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var block AttentionBlock
		err = rows.Scan(&block.Reason, &block.SubjectID, &block.Path)
		if err != nil {
			return AttentionBlock{}, false, fmt.Errorf("failed to scan attention: %w", err)
		}
		if blocksKind(policy, block, clusterID) {
			return block, true, rows.Err()
		}
	}
	return AttentionBlock{}, false, rows.Err()
}

// blocksKind decides whether one active attention row blocks a kind under its policy.
func blocksKind(policy AttentionPolicy, block AttentionBlock, clusterID string) bool {
	// A contributor-failure warning never blocks: the cluster is kept and only flagged.
	if block.Reason == AttentionContributorFailed {
		return false
	}
	if policy.Exempt(block.Reason) {
		return false
	}
	if block.Reason == AttentionIdentityMismatch {
		return block.SubjectID == clusterID
	}
	if len(policy.DeclaredPaths) == 0 {
		return true
	}
	return slices.Contains(policy.DeclaredPaths, block.Path)
}
