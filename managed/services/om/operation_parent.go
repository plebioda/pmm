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
	"context"
	"fmt"

	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// ParentMode is how a parent kind relates to its children.
type ParentMode int

const (
	// ParentModeOwning is an ordinary operation whose status is its own and whose children are follow-on
	// work started once it is terminal and has released its locks.
	ParentModeOwning ParentMode = iota
	// ParentModeContainer is a plan with no steps or locks whose status is derived from its children.
	ParentModeContainer
)

// reasonChildFailed is the error code a container parent carries when a child did not succeed.
const reasonChildFailed = "child_failed"

// ChildCounts is the per-status tally of a parent's children the read API exposes.
type ChildCounts struct {
	Succeeded int
	Failed    int
	Cancelled int
	Total     int
}

// childCounts tallies a parent's children by outcome, folding rolled_back and abandoned into the failed
// bucket, so a container's read API can render "N of M" without the caller re-deriving it.
func childCounts(q *reform.Querier, parentID string) (ChildCounts, error) {
	rows, err := q.Query(
		"SELECT status, count(*) FROM om_operations WHERE parent_operation_id = $1 GROUP BY status", parentID)
	if err != nil {
		return ChildCounts{}, fmt.Errorf("failed to count children: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	counts := ChildCounts{}
	for rows.Next() {
		var status string
		var n int
		err = rows.Scan(&status, &n)
		if err != nil {
			return ChildCounts{}, fmt.Errorf("failed to scan child counts: %w", err)
		}
		counts.Total += n
		switch models.OmOperationStatus(status) {
		case models.OmOperationSucceeded:
			counts.Succeeded += n
		case models.OmOperationFailed, models.OmOperationRolledBack, models.OmOperationAbandoned:
			counts.Failed += n
		case models.OmOperationCancelled:
			counts.Cancelled += n
		}
	}
	return counts, rows.Err()
}

// childrenAllTerminal reports whether every child is terminal, counting a failed child as terminal only
// when its kind is not resumable, since a resumable one still awaits Resume or Abandon.
func childrenAllTerminal(q *reform.Querier, reg *OperationRegistry, parentID string) (bool, error) {
	rows, err := q.SelectAllFrom(models.OmOperationTable,
		"WHERE parent_operation_id = $1 AND status NOT IN ('succeeded', 'cancelled', 'rolled_back', 'abandoned')", parentID)
	if err != nil {
		return false, fmt.Errorf("failed to read children progress: %w", err)
	}
	for _, row := range rows {
		child := row.(*models.OmOperation) //nolint:forcetypeassert
		if child.Status != models.OmOperationFailed {
			return false, nil
		}
		kind, ok := reg.Kind(child.Kind)
		if ok && kind.Resumable {
			return false, nil
		}
	}
	return true, nil
}

// deriveContainerParent derives a running container's status from its children: nothing while any child is
// non-terminal, succeeded when every child succeeded, failed when any did not or a zero-cluster plan runs.
func deriveContainerParent(ctx context.Context, db *reform.DB, op *models.OmOperation, kind OperationKind, reg *OperationRegistry, epoch int64) (bool, error) {
	allTerminal, err := childrenAllTerminal(db.Querier, reg, op.ID)
	if err != nil {
		return false, err
	}
	if !allTerminal {
		return false, nil
	}
	counts, err := childCounts(db.Querier, op.ID)
	if err != nil {
		return false, err
	}
	final := models.OmOperationSucceeded
	if counts.Succeeded != counts.Total {
		final = models.OmOperationFailed
	}
	return finalizeContainer(ctx, db, op, kind, final, epoch)
}

// finalizeContainer moves a running container to its derived terminal status under the epoch fence, runs
// the matching hook and applies the shared terminal cleanup.
func finalizeContainer(ctx context.Context, db *reform.DB, op *models.OmOperation, kind OperationKind, final models.OmOperationStatus, epoch int64) (bool, error) {
	moved := false
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		query := "UPDATE om_operations SET status = $1, version = version + 1 " +
			"WHERE id = $2 AND status = 'running' AND version = $3 AND EXISTS (SELECT 1 FROM om_leader_lease WHERE epoch = $4)"
		args := []any{string(final), op.ID, op.Version, epoch}
		if final != models.OmOperationSucceeded {
			query = "UPDATE om_operations SET status = $1, error_code = $5, version = version + 1 " +
				"WHERE id = $2 AND status = 'running' AND version = $3 AND EXISTS (SELECT 1 FROM om_leader_lease WHERE epoch = $4)"
			args = append(args, reasonChildFailed)
		}
		res, err := tx.Exec(query, args...)
		if err != nil {
			return err
		}
		advanced, err := res.RowsAffected()
		if err != nil || advanced == 0 {
			return err
		}
		moved = true
		if final == models.OmOperationSucceeded {
			if kind.OnSucceeded != nil {
				err = kind.OnSucceeded(tx, op)
				if err != nil {
					return err
				}
			}
		} else if kind.OnTerminal != nil {
			err = kind.OnTerminal(tx, op)
			if err != nil {
				return err
			}
		}
		return finalizeTerminal(tx.Querier, op.ID)
	})
	if err != nil {
		return false, fmt.Errorf("failed to finalize container parent: %w", err)
	}
	return moved, nil
}

// cancelContainer cancels a container plan: before approval it just cancels the plan, after approval it
// cascades to the plan's non-terminal children, each cluster's own operation cancelled independently.
func cancelContainer(ctx context.Context, db *reform.DB, op *models.OmOperation, seenVersion int32, cancelledBy string, kind OperationKind, reg *OperationRegistry) (bool, error) {
	moved := false
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		from := op.Status
		if from == models.OmOperationRunning {
			err := cascadeCancelChildren(ctx, tx, op.ID, reg)
			if err != nil {
				return err
			}
		}
		advanced, err := advanceStatus(tx.Querier, op.ID, from, models.OmOperationCancelled, seenVersion)
		if err != nil {
			return err
		}
		if !advanced {
			return nil
		}
		moved = true
		err = finalizeTerminal(tx.Querier, op.ID)
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE om_operations SET cancelled_by = $1 WHERE id = $2", cancelledBy, op.ID)
		if err != nil {
			return fmt.Errorf("failed to record cancellation: %w", err)
		}
		if kind.OnTerminal != nil {
			return kind.OnTerminal(tx, op)
		}
		return nil
	})
	return moved, err
}

// cascadeCancelChildren cancels every non-terminal child of a container, releasing its locks and running
// its own kind's terminal hook so each affected cluster is cleaned up independently.
func cascadeCancelChildren(ctx context.Context, tx *reform.TX, parentID string, reg *OperationRegistry) error {
	rows, err := tx.SelectAllFrom(models.OmOperationTable,
		"WHERE parent_operation_id = $1 AND status NOT IN ('succeeded', 'cancelled', 'rolled_back', 'abandoned')", parentID)
	if err != nil {
		return fmt.Errorf("failed to list children to cancel: %w", err)
	}
	for _, row := range rows {
		child := row.(*models.OmOperation) //nolint:forcetypeassert
		res, err := tx.Exec(
			"UPDATE om_operations SET status = 'cancelled', version = version + 1 "+
				"WHERE id = $1 AND status NOT IN ('succeeded', 'cancelled', 'rolled_back', 'abandoned')", child.ID)
		if err != nil {
			return err
		}
		cancelled, err := res.RowsAffected()
		if err != nil || cancelled == 0 {
			return err
		}
		err = finalizeTerminal(tx.Querier, child.ID)
		if err != nil {
			return err
		}
		if reg == nil {
			continue
		}
		childKind, ok := reg.Kind(child.Kind)
		if ok && childKind.OnTerminal != nil {
			err = childKind.OnTerminal(tx, child)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// startFollowOnChild moves a queued follow-on child to checking under the epoch fence once its parent is
// terminal and has released its locks, stamping the child's deadline from its kind.
func startFollowOnChild(ctx context.Context, db *reform.DB, child *models.OmOperation, kind OperationKind, epoch int64) error {
	deadline := deadlineFromNow(kind.Deadline)
	return db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, err := tx.Exec(
			"UPDATE om_operations SET status = 'checking', deadline_at = $1, version = version + 1 "+
				"WHERE id = $2 AND status = 'queued' AND version = $3 AND EXISTS (SELECT 1 FROM om_leader_lease WHERE epoch = $4)",
			deadline, child.ID, child.Version, epoch)
		return err
	})
}

// cancelFollowOnChild cancels a queued follow-on child whose parent ended without success, so no follow-on
// work runs on a cluster whose parent operation failed, rolled back, was cancelled or abandoned.
func cancelFollowOnChild(ctx context.Context, db *reform.DB, child *models.OmOperation, epoch int64) error {
	return db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		res, err := tx.Exec(
			"UPDATE om_operations SET status = 'cancelled', version = version + 1, finished_at = now() "+
				"WHERE id = $1 AND status = 'queued' AND version = $2 AND EXISTS (SELECT 1 FROM om_leader_lease WHERE epoch = $3)",
			child.ID, child.Version, epoch)
		if err != nil {
			return err
		}
		cancelled, err := res.RowsAffected()
		if err != nil || cancelled == 0 {
			return err
		}
		return releaseLocks(tx.Querier, child.ID)
	})
}

// parentReleasedLocks reports whether a parent operation holds no locks, so a follow-on child is not
// started while the parent still holds the cluster lock the child needs.
func parentReleasedLocks(q *reform.Querier, parentID string) (bool, error) {
	var held int
	err := q.QueryRow("SELECT count(*) FROM om_locks WHERE operation_id = $1", parentID).Scan(&held)
	if err != nil {
		return false, fmt.Errorf("failed to read parent locks: %w", err)
	}
	return held == 0, nil
}
