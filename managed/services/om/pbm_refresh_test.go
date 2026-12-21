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
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// installedReadings gives every member a reading of an installed agent and the cluster a read that found no
// storage, all collected at.
func (r pbmRun) installedReadings(at time.Time) {
	for _, memberID := range r.memberIDs {
		r.reader.facts[memberID] = map[string]any{factPbmHostInstalled: true}
		r.reader.at[memberID] = at
	}
	r.reader.facts[r.clusterID] = map[string]any{factPbmClusterState: pbmStateNotConfigured}
	r.reader.at[r.clusterID] = at
}

// removedReadings gives every member a reading of no agent, collected at.
func (r pbmRun) removedReadings(at time.Time) {
	for _, memberID := range r.memberIDs {
		r.reader.facts[memberID] = map[string]any{factPbmHostInstalled: false}
		r.reader.at[memberID] = at
	}
}

// mustJSON encodes a step reference.
func mustJSON(t *testing.T, ref pbmStepRef) []byte {
	t.Helper()
	encoded, err := json.Marshal(ref)
	require.NoError(t, err)
	return encoded
}

// storeResult records a probe's result on the step, as the driver does before the next probe.
func storeResult(t *testing.T, db *reform.DB, key string, result []byte) {
	t.Helper()
	_, err := db.Exec("UPDATE om_operation_steps SET result = $1 WHERE idempotency_key = $2", result, key)
	require.NoError(t, err)
}

func TestPbmRefreshStep(t *testing.T) {
	started := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	scan := func(state string) *scanRun {
		return &scanRun{RunID: "scan-1", Status: state, StartedAt: started}
	}

	t.Run("an install waits for readings collected after its scan, then succeeds", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, nil)
		run.installedReadings(started.Add(-time.Second))
		run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, key, pbmTestHosts[0]).
			Return(scan(scanRunRunning), nil).Once()
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunRunning), nil).Once()

		result, resultJSON, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultTimedOut, result, "a reading from before the scan does not count")
		ref := decodeStepRef(t, resultJSON)
		assert.Equal(t, "scan-1", ref.RunID)
		assert.Equal(t, started, ref.ScanStartedAt.UTC())
		require.NotNil(t, ref.RequestedAt)
		assert.Empty(t, ref.Reason)
		storeResult(t, db, key, resultJSON)

		run.installedReadings(started.Add(time.Second))
		run.reader.at[run.clusterID] = started.Add(-time.Second)
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunPartial), nil).Once()
		result, resultJSON, err = run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultTimedOut, result, "the members alone do not refresh an install without the cluster's read")
		storeResult(t, db, key, resultJSON)

		run.reader.at[run.clusterID] = started.Add(time.Second)
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunSuccess), nil).Once()
		result, resultJSON, err = run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultOk, result)
		assert.Equal(t, "scan-1", decodeStepRef(t, resultJSON).RunID, "a later probe reads the scan it requested, never a new one")
	})

	t.Run("an uninstall reads the members without a cluster read", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmUninstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, nil)
		run.removedReadings(started.Add(time.Second))
		run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, key, "").
			Return(scan(scanRunRunning), nil).Once()
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunSuccess), nil).Once()

		result, _, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultOk, result)
	})

	t.Run("succeeds without a scan when no member took a host step", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmUninstallKind)
		params := pbmParamsOf(run.op)
		for i := range params.Members {
			params.Members[i].HostStep = false
		}
		encoded, err := json.Marshal(params)
		require.NoError(t, err)
		run.op.Params = encoded
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, nil)

		result, _, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultOk, result)
	})

	t.Run("fails once the wait is over, with the reason the operation shows", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, pbmStepRef{
			RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now().Add(-pbmRefreshWait - time.Second)),
		})
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunRunning), nil).Once()

		result, resultJSON, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultFailed, result)
		assert.Equal(t, pbmReasonStateNotRefreshed, decodeStepRef(t, resultJSON).Reason)

		_, err = db.Exec("UPDATE om_operation_steps SET status = $1, result = $2, finished_at = now() WHERE idempotency_key = $3",
			models.OmStepFailed, resultJSON, key)
		require.NoError(t, err)
		run.op.Status, run.op.ErrorCode = models.OmOperationFailed, new(string(StepResultFailed))
		detail, host := pbmFailure(db.Querier, run.op)
		require.NotNil(t, detail)
		assert.Equal(t, "PBM was installed and verified, but the backup state could not be refreshed", *detail)
		assert.Nil(t, host, "the refresh runs on the replica set, not on a member")
	})

	t.Run("succeeds past the wait when the readings arrived", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, pbmStepRef{
			RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now().Add(-pbmRefreshWait - time.Second)),
		})
		run.installedReadings(started.Add(time.Second))
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunSuccess), nil).Once()

		result, _, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultOk, result)
	})

	for _, state := range []string{"failed", "skipped"} {
		t.Run("fails at once when the scan is "+state, func(t *testing.T) {
			db := lockTestDB(t)
			run := newPbmRun(t, db, pbmInstallKind)
			plan := run.runPlan(-1, pbmRefreshStep)
			key := run.step(t, db, plan, nil)
			run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, key, pbmTestHosts[0]).
				Return(scan(scanRunRunning), nil).Once()
			run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(state), nil).Once()

			result, resultJSON, err := run.executor.Run(t.Context(), plan, key)
			require.NoError(t, err)
			assert.Equal(t, StepResultFailed, result)
			assert.Equal(t, pbmReasonStateNotRefreshed, decodeStepRef(t, resultJSON).Reason)
		})
	}

	t.Run("retries a scan it could not request until the wait is over", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, nil)
		unreachable := status.Error(codes.Unavailable, "PMM Extensions is unreachable: connection refused")
		run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, key, pbmTestHosts[0]).
			Return(nil, unreachable).Twice()

		result, resultJSON, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultTimedOut, result)
		ref := decodeStepRef(t, resultJSON)
		assert.Empty(t, ref.RunID)
		require.NotNil(t, ref.RequestedAt)

		ref.RequestedAt = new(time.Now().Add(-pbmRefreshWait - time.Second))
		storeResult(t, db, key, mustJSON(t, ref))
		result, resultJSON, err = run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultFailed, result)
		assert.Equal(t, pbmReasonStateNotRefreshed, decodeStepRef(t, resultJSON).Reason)
	})

	t.Run("keeps waiting while the readings cannot be read, then fails", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, pbmStepRef{RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now())})
		run.installedReadings(started.Add(time.Second))
		run.reader.errs = map[string]error{run.clusterID: status.Error(codes.Unavailable, "PMM Extensions is unreachable: connection refused")}
		run.scans.On("getScanRun", mock.Anything, "scan-1").Return(scan(scanRunSuccess), nil).Twice()

		result, _, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultTimedOut, result)

		storeResult(t, db, key, mustJSON(t, pbmStepRef{
			RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now().Add(-pbmRefreshWait - time.Second)),
		}))
		result, resultJSON, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultFailed, result)
		assert.Equal(t, pbmReasonStateNotRefreshed, decodeStepRef(t, resultJSON).Reason)
	})

	t.Run("keeps waiting while the scan cannot be read", func(t *testing.T) {
		db := lockTestDB(t)
		run := newPbmRun(t, db, pbmInstallKind)
		plan := run.runPlan(-1, pbmRefreshStep)
		key := run.step(t, db, plan, pbmStepRef{RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now())})
		run.scans.On("getScanRun", mock.Anything, "scan-1").
			Return(nil, status.Error(codes.Unavailable, "PMM Extensions is unreachable: connection refused")).Once()

		result, _, err := run.executor.Run(t.Context(), plan, key)
		require.NoError(t, err)
		assert.Equal(t, StepResultTimedOut, result)
	})
}

func TestPbmRefreshResume(t *testing.T) {
	db := lockTestDB(t)
	run := newPbmRun(t, db, pbmInstallKind)
	kind := PbmInstallKind()
	require.NoError(t, acquireLocks(db.Querier, run.op.ID, kind.LockSet(run.op)))
	epoch := acquireLease(t, db.Querier, "driver")
	plans := kind.Steps(run.op)
	refresh := plans[len(plans)-1]
	require.Equal(t, pbmRefreshStep, refresh.Step)
	for _, plan := range plans[:len(plans)-1] {
		run.step(t, db, plan, nil)
	}
	_, err := db.Exec("UPDATE om_operation_steps SET status = $1 WHERE operation_id = $2", models.OmStepSucceeded, run.op.ID)
	require.NoError(t, err)

	run.removedReadings(time.Now().Add(-time.Hour))
	summary, err := buildPbmSummary(t.Context(), run.reader, db.Querier, run.clusterID, time.Now())
	require.NoError(t, err)
	assert.Equal(t, pbmStateNotInstalled, summary.State, "the reading before the install")

	first, second := refresh.idempotencyKey(run.op.ID, 1), refresh.idempotencyKey(run.op.ID, 2)
	firstStart := time.Now().UTC().Add(-time.Minute)
	run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, first, pbmTestHosts[0]).
		Return(&scanRun{RunID: "scan-1", Status: scanRunRunning, StartedAt: firstStart}, nil).Once()
	run.scans.On("getScanRun", mock.Anything, "scan-1").
		Return(&scanRun{RunID: "scan-1", Status: "failed", StartedAt: firstStart}, nil).Once()

	outcome, err := driveRunning(t.Context(), db, run.op.ID, kind, run.executor, epoch)
	require.NoError(t, err)
	assert.Equal(t, RunStepFailed, outcome)
	op, _, err := getOperation(db.Querier, run.op.ID)
	require.NoError(t, err)
	require.Equal(t, models.OmOperationFailed, op.Status)
	detail, _ := pbmFailure(db.Querier, op)
	require.NotNil(t, detail)
	assert.Equal(t, "PBM was installed and verified, but the backup state could not be refreshed", *detail)

	resumed, err := resumeOperation(t.Context(), db, op, op.Version, kind)
	require.NoError(t, err)
	require.True(t, resumed)

	secondStart := time.Now().UTC()
	run.scans.On("startClusterScan", mock.Anything, run.clusterID, scanProfileManaged, second, pbmTestHosts[0]).
		Return(&scanRun{RunID: "scan-2", Status: scanRunRunning, StartedAt: secondStart}, nil).Once()
	run.scans.On("getScanRun", mock.Anything, "scan-2").
		Run(func(mock.Arguments) { run.installedReadings(secondStart.Add(time.Second)) }).
		Return(&scanRun{RunID: "scan-2", Status: scanRunSuccess, StartedAt: secondStart}, nil).Once()

	outcome, err = driveRunning(t.Context(), db, run.op.ID, kind, run.executor, epoch)
	require.NoError(t, err)
	assert.Equal(t, RunStepSucceeded, outcome)
	outcome, err = driveRunning(t.Context(), db, run.op.ID, kind, run.executor, epoch)
	require.NoError(t, err)
	assert.Equal(t, RunOperationSucceeded, outcome)

	var attempts []int
	rows, err := db.Query("SELECT attempt FROM om_operation_steps WHERE operation_id = $1 AND step = $2 ORDER BY attempt",
		run.op.ID, pbmRefreshStep)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var attempt int
		require.NoError(t, rows.Scan(&attempt))
		attempts = append(attempts, attempt)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, []int{1, 2}, attempts, "the resume reran the refresh alone, as a new attempt")
	assert.Equal(t, len(plans)+1, stepCount(t, db, run.op.ID))

	summary, err = buildPbmSummary(t.Context(), run.reader, db.Querier, run.clusterID, time.Now())
	require.NoError(t, err)
	assert.Equal(t, pbmStateNotConfigured, summary.State, "the summary reads the install's state as soon as it succeeded")
}
