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
	"time"
)

// pbmRefreshWait bounds how long the refresh step waits for a reading collected after its scan request.
const pbmRefreshWait = 5 * time.Minute

// pbmReasonStateNotRefreshed ends a refresh step whose scan failed or brought no fresh reading in time.
const pbmReasonStateNotRefreshed = "state_not_refreshed"

// runRefreshStep scans the cluster under the step's key and succeeds once the stepped members, and after an install
// the cluster's backup read, have readings collected since the scan started.
func (e *pbmStepExecutor) runRefreshStep(ctx context.Context, idempotencyKey string, params pbmParams, ref pbmStepRef) (StepResultKind, []byte, error) {
	subjects := make([]CheckSubject, 0, len(params.Members)+1)
	reader := ""
	for _, member := range params.Members {
		if member.HostStep {
			subjects = append(subjects, CheckSubject{Kind: subjectKindMember, Key: member.MemberID})
			if reader == "" && e.op.Kind == pbmInstallKind {
				reader = member.Host
			}
		}
	}
	if len(subjects) == 0 {
		return pbmStepResult(StepResultOk, ref)
	}
	if reader != "" {
		subjects = append(subjects, CheckSubject{Kind: subjectKindCluster, Key: params.ClusterID})
	}
	now := time.Now()
	if ref.RequestedAt == nil {
		ref.RequestedAt = &now
	}
	waited := now.Sub(*ref.RequestedAt) > pbmRefreshWait
	if ref.RunID == "" {
		run, err := e.scans.startClusterScan(ctx, params.ClusterID, scanProfileManaged, idempotencyKey, reader)
		if err != nil {
			e.l.WithField("operation_id", e.op.ID).WithError(err).Debug("failed to request the backup state scan")
			return refreshPending(ref, waited)
		}
		ref.RunID, ref.ScanStartedAt = run.RunID, &run.StartedAt
	}
	run, err := e.scans.getScanRun(ctx, ref.RunID)
	if err != nil {
		e.l.WithField("operation_id", e.op.ID).WithError(err).Debug("failed to read the backup state scan")
		return refreshPending(ref, waited)
	}
	fresh, err := e.collectedSince(ctx, subjects, *ref.ScanStartedAt)
	if err != nil {
		e.l.WithField("operation_id", e.op.ID).WithError(err).Debug("failed to read the backup state")
		return refreshPending(ref, waited)
	}
	if fresh {
		return pbmStepResult(StepResultOk, ref)
	}
	if run.Status != scanRunRunning && run.Status != scanRunSuccess && run.Status != scanRunPartial {
		ref.Reason = pbmReasonStateNotRefreshed
		return pbmStepResult(StepResultFailed, ref)
	}
	return refreshPending(ref, waited)
}

// refreshPending keeps the refresh step waiting, or fails it once the wait is over.
func refreshPending(ref pbmStepRef, waited bool) (StepResultKind, []byte, error) {
	if waited {
		ref.Reason = pbmReasonStateNotRefreshed
		return pbmStepResult(StepResultFailed, ref)
	}
	return pbmStepResult(StepResultTimedOut, ref)
}

// collectedSince reports whether every subject has a managed reading collected at or after since.
func (e *pbmStepExecutor) collectedSince(ctx context.Context, subjects []CheckSubject, since time.Time) (bool, error) {
	for _, subject := range subjects {
		facts, collectedAt, err := e.reader.Observation(ctx, subject.Kind, subject.Key, scanProfileManaged)
		if err != nil {
			return false, err
		}
		if len(facts) == 0 || collectedAt.Before(since) {
			return false, nil
		}
	}
	return true, nil
}
