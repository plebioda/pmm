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
	"errors"
	"fmt"
	"strconv"
	"time"

	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// driveChecking runs a checking operation's check set and routes it: a blocking rule fails it, a
// confirming kind awaits confirmation, else the start gate runs it; a stale report requests a rescan.
func driveChecking(
	ctx context.Context, db *reform.DB, op *models.OmOperation, kind OperationKind, checkSet CheckSet,
	facts map[string]any, ages map[string]time.Duration, subjectFacts map[string]map[string]any, scanRequester ScanRequester, checks CheckProvider,
	verifier VerifyProvider,
) (StartOutcome, error) {
	if op.ClusterID == nil && !kind.ClusterLess {
		return "", errors.New("driver needs a cluster-scoped operation")
	}
	if kind.SealPlan != nil {
		outcome, err := kind.SealPlan(op, facts, subjectFacts)
		if err != nil {
			return "", err
		}
		switch {
		case outcome.Pending:
			return requestRescan(op, scanRequester)
		case outcome.Changed:
			return resealPlan(ctx, db, op, outcome.Params)
		}
	}
	if op.RescanRequestedAt != nil {
		sinceAsked := time.Since(*op.RescanRequestedAt)
		if awaitingFreshReport(checkSet, facts, ages, sinceAsked) {
			if op.Status == models.OmOperationAwaitingPermissions && sinceAsked > permissionsScanRetry {
				return CheckRescanRequested, askFreshReport(ctx, db, op)
			}
			return requestRescan(op, scanRequester)
		}
		err := clearRescanRequestedAt(ctx, db, op.ID)
		if err != nil {
			return "", err
		}
	}
	digest, err := computeReportDigest(checkSet, facts)
	if err != nil {
		return "", err
	}
	if staleOrMissing(checkSet, facts, ages) {
		return requestRescan(op, scanRequester)
	}
	if op.ReportDigest != nil {
		stale, err := reportStale(checkSet, *op.ReportDigest, facts, ages)
		if err != nil {
			return "", err
		}
		if stale {
			return requestRescan(op, scanRequester)
		}
	}
	block := runBlockingRules(checkSet, CheckContext{ClusterID: clusterScope(op), Facts: facts, SubjectFacts: subjectFacts})
	if block.Blocked {
		// A host admin may have just fixed the block, so only a reading newer than the operation refuses it.
		if kind.Permissions != nil && awaitingFreshReport(checkSet, facts, ages, time.Since(op.CreatedAt)) {
			return CheckRescanRequested, askFreshReport(ctx, db, op)
		}
		return failChecking(ctx, db, op, block.Reason)
	}
	if kind.Permissions != nil {
		outcome, err := gatePermissions(ctx, db, op, kind, ages, subjectFacts)
		if err != nil || outcome != "" {
			return outcome, err
		}
	}
	if kind.RequiresVerify != nil && kind.RequiresVerify(op) {
		if op.Status == models.OmOperationChecking {
			return enterVerifyPending(ctx, db, op, kind)
		}
		verified, verifyErr := runVerify(ctx, verifier, op)
		if verifyErr != nil {
			return "", verifyErr
		}
		if !verified {
			return CheckVerifyPending, nil
		}
	}
	if kind.Confirms(op.Trigger) {
		return awaitConfirmation(ctx, db, op, digest, kind.confirmPhrase(op))
	}
	recheck := recheckReadiness(ctx, checks, op, kind)
	return startGate(ctx, db, op, op.Status, op.Version, nil, kind, lockSubjects(kind.LockSet(op)), recheck)
}

// recheckReadiness re-reads the operation's check inputs and reports whether readiness has drifted,
// gone missing or aged out since it was judged, so the start gate returns a stale plan to checking.
func recheckReadiness(ctx context.Context, checks CheckProvider, op *models.OmOperation, kind OperationKind) Recheck {
	return func(*reform.TX) (bool, error) {
		set, facts, ages, subjectFacts, err := checks.CheckInputs(ctx, op, kind)
		if err != nil {
			return false, err
		}
		if staleOrMissing(set, facts, ages) {
			return true, nil
		}
		if op.ReportDigest != nil {
			stale, err := reportStale(set, *op.ReportDigest, facts, ages)
			if err != nil {
				return false, err
			}
			if stale {
				return true, nil
			}
		}
		return runBlockingRules(set, CheckContext{ClusterID: clusterScope(op), Facts: facts, SubjectFacts: subjectFacts}).Blocked, nil
	}
}

// staleOrMissing reports whether a fact the check set declares is absent or over its max age, so the
// driver requests a fresh scan and stays checking instead of judging readiness on stale or missing input.
func staleOrMissing(checkSet CheckSet, facts map[string]any, ages map[string]time.Duration) bool {
	for _, declared := range checkSet.Facts {
		_, present := facts[declared.Name]
		if !present {
			return true
		}
		if declared.MaxAge > 0 && ages[declared.Name] > declared.MaxAge {
			return true
		}
	}
	return false
}

// clusterScope returns an operation's cluster id, or the empty string for a cluster-less install.
func clusterScope(op *models.OmOperation) string {
	if op.ClusterID == nil {
		return ""
	}
	return *op.ClusterID
}

// awaitingFreshReport reports whether a declared fact is still absent or was collected before an explicit
// resume, so the driver waits for the scan it requested rather than judging a reading from before the fix.
func awaitingFreshReport(checkSet CheckSet, facts map[string]any, ages map[string]time.Duration, sinceResume time.Duration) bool {
	for _, declared := range checkSet.Facts {
		_, present := facts[declared.Name]
		if !present {
			return true
		}
		if ages[declared.Name] > sinceResume {
			return true
		}
	}
	return false
}

// clearRescanRequestedAt drops the resume's rescan request once a reading collected after it has arrived,
// so later checking ticks judge the refreshed facts under their normal max age.
func clearRescanRequestedAt(ctx context.Context, db *reform.DB, operationID string) error {
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, execErr := tx.Exec("UPDATE om_operations SET rescan_requested_at = NULL WHERE id = $1", operationID)
		return execErr
	})
	if err != nil {
		return fmt.Errorf("failed to clear rescan request: %w", err)
	}
	return nil
}

// requestRescan issues a scan request for a stale or over-age report and leaves the operation
// checking; the fake records it in tests and E0-T4 fulfils it.
func requestRescan(op *models.OmOperation, scanRequester ScanRequester) (StartOutcome, error) {
	key := op.ID + ":" + strconv.Itoa(int(op.Version))
	if op.RescanRequestedAt != nil {
		key += ":" + strconv.FormatInt(op.RescanRequestedAt.UnixMicro(), 10)
	}
	err := scanRequester.RequestScan(op.ID, op.Kind+"_check", key)
	if err != nil {
		return "", fmt.Errorf("failed to request rescan: %w", err)
	}
	return CheckRescanRequested, nil
}

// runVerify runs a kind's verification gate, erroring when a kind requires one but none is configured.
func runVerify(ctx context.Context, verifier VerifyProvider, op *models.OmOperation) (bool, error) {
	if verifier == nil {
		return false, errors.New("operation requires verification but no verifier is configured")
	}
	return verifier.Verify(ctx, op)
}

// resealPlan writes a kind's rewritten params and bumps the plan revision, keeping the operation's
// current status so the next tick scans the newly sealed subjects; the confirm CAS fences a confirm raised before it.
func resealPlan(ctx context.Context, db *reform.DB, op *models.OmOperation, params []byte) (StartOutcome, error) {
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, err := tx.Exec(
			"UPDATE om_operations SET params = $1, params_revision = params_revision + 1, version = version + 1 "+
				"WHERE id = $2 AND status = $3 AND version = $4",
			params, op.ID, string(op.Status), op.Version)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("failed to reseal plan: %w", err)
	}
	return CheckRescanRequested, nil
}

// enterVerifyPending moves a checking operation whose checks passed to verify_pending and runs the kind's
// OnVerifyPending hook once, so an operator-facing credential is minted only after the gate is cleared.
func enterVerifyPending(ctx context.Context, db *reform.DB, op *models.OmOperation, kind OperationKind) (StartOutcome, error) {
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		res, execErr := tx.Exec(
			"UPDATE om_operations SET status = 'verify_pending', version = version + 1 "+
				"WHERE id = $1 AND status = 'checking' AND version = $2",
			op.ID, op.Version)
		if execErr != nil {
			return execErr
		}
		moved, execErr := res.RowsAffected()
		if execErr != nil {
			return execErr
		}
		if moved == 0 || kind.OnVerifyPending == nil {
			return nil
		}
		return kind.OnVerifyPending(tx, op)
	})
	if err != nil {
		return "", fmt.Errorf("failed to enter verify_pending: %w", err)
	}
	return CheckVerifyPending, nil
}

// failChecking moves a checking or verify_pending operation to failed with a stable error code naming the block.
func failChecking(ctx context.Context, db *reform.DB, op *models.OmOperation, reason string) (StartOutcome, error) {
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, err := tx.Exec(
			"UPDATE om_operations SET status = 'failed', error_code = $1, version = version + 1, finished_at = now() "+
				"WHERE id = $2 AND status = $3 AND version = $4",
			reason, op.ID, string(op.Status), op.Version)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("failed to fail checking operation: %w", err)
	}
	return CheckFailed, nil
}

// awaitConfirmation seals the reviewed report digest (and any confirm phrase) and moves a checking or
// verify_pending operation to awaiting_confirmation; the confirm CAS fences that digest and the already-sealed plan.
func awaitConfirmation(ctx context.Context, db *reform.DB, op *models.OmOperation, digest, phrase string) (StartOutcome, error) {
	var phrasePtr *string
	if phrase != "" {
		phrasePtr = &phrase
	}
	err := db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, err := tx.Exec(
			"UPDATE om_operations SET status = 'awaiting_confirmation', report_digest = $1, confirm_phrase = $2, version = version + 1 "+
				"WHERE id = $3 AND status = $4 AND version = $5",
			digest, phrasePtr, op.ID, string(op.Status), op.Version)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("failed to await confirmation: %w", err)
	}
	return AwaitingConfirmation, nil
}

// lockSubjects returns the cluster/member/replica-set resource ids a lock set names, for the
// attention gate; node locks are cross-cluster and are not attention subjects.
func lockSubjects(resources []LockResource) []string {
	subjects := make([]string, 0, len(resources))
	for _, r := range resources {
		if r.Kind == "cluster" || r.Kind == "member" || r.Kind == "replica_set" {
			subjects = append(subjects, r.ID)
		}
	}
	return subjects
}

// A parked operation re-scans its hosts one scan at a time, letting each stand for a share of its wait so far
// held between the first and last gap; a scan that has not landed by the retry is asked for again.
const (
	permissionsRecheckFirst = 30 * time.Second
	permissionsRecheckLast  = 2 * time.Minute
	permissionsRecheckShare = 4
	permissionsScanRetry    = 5 * time.Minute
)

// gatePermissions runs a kind's permission gate: it seals the route and requests, parks the operation while
// a host admin's approval is pending, and returns a parked operation to checking once its hosts allow it.
func gatePermissions(
	ctx context.Context, db *reform.DB, op *models.OmOperation, kind OperationKind,
	ages map[string]time.Duration, subjectFacts map[string]map[string]any,
) (StartOutcome, error) {
	now := time.Now()
	verdict, err := kind.Permissions(op, subjectFacts, now)
	if err != nil {
		return "", err
	}
	parked := op.Status == models.OmOperationAwaitingPermissions
	if parked && verdict.Pending && !verdict.Changed {
		if lastScanAge(ages) < permissionsRecheckGap(now.Sub(verdict.Since)) {
			return CheckAwaitingPerms, nil
		}
		return CheckAwaitingPerms, askFreshReport(ctx, db, op)
	}
	if !parked && !verdict.Pending && !verdict.Changed {
		return "", nil
	}
	params := op.Params
	if verdict.Changed {
		params = verdict.Params
	}
	next, outcome := op.Status, CheckPermsSealed
	switch {
	case verdict.Pending:
		next, outcome = models.OmOperationAwaitingPermissions, CheckAwaitingPerms
	case parked:
		next = models.OmOperationChecking
	}
	err = db.InTransactionContext(ctx, nil, func(tx *reform.TX) error {
		_, err := tx.Exec(
			"UPDATE om_operations SET params = $1, status = $2, deadline_at = $3, version = version + 1 "+
				"WHERE id = $4 AND status = $5 AND version = $6",
			params, string(next), permissionsDeadline(op, kind, parked && next == models.OmOperationChecking),
			op.ID, string(op.Status), op.Version)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("failed to record the operation's permissions: %w", err)
	}
	return outcome, nil
}

// permissionsDeadline keeps an operation's deadline, restarting it when the operation leaves the approval
// wait so the time a host admin took is not counted against the run.
func permissionsDeadline(op *models.OmOperation, kind OperationKind, restart bool) *time.Time {
	if restart {
		return deadlineFromNow(kind.Deadline)
	}
	return op.DeadlineAt
}

// permissionsRecheckGap is how long a parked operation lets its last scan stand.
func permissionsRecheckGap(waited time.Duration) time.Duration {
	return min(max(waited/permissionsRecheckShare, permissionsRecheckFirst), permissionsRecheckLast)
}

// lastScanAge is how long ago the oldest of an operation's subjects was last scanned.
func lastScanAge(ages map[string]time.Duration) time.Duration {
	var oldest time.Duration
	for _, age := range ages {
		oldest = max(oldest, age)
	}
	return oldest
}

// askFreshReport has the next tick request a scan keyed by the time it was asked for, and wait until it lands.
func askFreshReport(ctx context.Context, db *reform.DB, op *models.OmOperation) error {
	_, err := db.WithContext(ctx).Exec(
		"UPDATE om_operations SET rescan_requested_at = now() WHERE id = $1 AND status = $2 AND version = $3",
		op.ID, string(op.Status), op.Version)
	if err != nil {
		return fmt.Errorf("failed to ask for a fresh report: %w", err)
	}
	return nil
}
