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
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"gopkg.in/reform.v1"

	omv1 "github.com/percona/pmm/api/om/v1"
	"github.com/percona/pmm/managed/models"
)

func TestGetOperationNamesTheHostsItWaitsFor(t *testing.T) {
	t.Parallel()
	const unread = "PMM has not read the members on node-b yet; check that their pmm-agents are connected"
	for _, kind := range []string{pbmConfigureKind, backupRunKind} {
		t.Run("a member that no check scan of "+kind+" has read", func(t *testing.T) {
			t.Parallel()
			db := parallelTestDB(t)
			run := newPbmRun(t, db, kind)
			svc := &Service{db: db, l: logrus.WithField("test", t.Name())}
			waiting := func() *string {
				resp, err := svc.GetOperation(t.Context(), &omv1.GetOperationRequest{OperationId: run.op.ID})
				require.NoError(t, err)
				return resp.Operation.WaitingDetail
			}
			_, err := db.Exec("UPDATE om_operations SET status = 'checking', created_at = now() - interval '1 minute' WHERE id = $1", run.op.ID)
			require.NoError(t, err)
			run.reader.at[run.memberIDs[0]] = time.Now()
			assert.Nil(t, waiting(), "nothing without a reader of the scans")
			svc.pbmFactReader = run.reader
			require.NotNil(t, waiting())
			assert.Equal(t, unread, *waiting())

			run.reader.errs = map[string]error{run.memberIDs[1]: errConnectionReset}
			assert.Nil(t, waiting(), "an operation is returned also when the scans cannot be read")
			run.reader.errs = nil
			run.reader.at[run.memberIDs[1]] = time.Now()
			assert.Nil(t, waiting(), "every member is read")
			run.reader.at[run.memberIDs[1]] = time.Time{}
			_, err = db.Exec("UPDATE om_operations SET status = 'running' WHERE id = $1", run.op.ID)
			require.NoError(t, err)
			assert.Nil(t, waiting(), "a running operation is past its check")
		})
	}

	t.Run("a backup agent a configure's refresh waits for", func(t *testing.T) {
		t.Parallel()
		db := parallelTestDB(t)
		run := newPbmRun(t, db, pbmConfigureKind)
		svc := &Service{db: db, l: logrus.WithField("test", t.Name())}
		waiting := func() *string {
			resp, err := svc.GetOperation(t.Context(), &omv1.GetOperationRequest{OperationId: run.op.ID})
			require.NoError(t, err)
			return resp.Operation.WaitingDetail
		}
		assert.Nil(t, waiting(), "no refresh began")
		run.step(t, db, run.runPlan(-1, pbmRefreshStep), pbmStepRef{
			RequestedAt: new(time.Now().Add(-2 * time.Minute)), Nodes: []string{"node-b:27018"},
		})
		require.NotNil(t, waiting())
		assert.Equal(t, "PBM reports that pbm-agent is not ok on node-b:27018; start it there or, if a host is gone for good, "+
			"remove that host from the replica set", *waiting())
		state := &omv1.PbmConfigureState{}
		require.NoError(t, pbmOpenConfigureCause(t.Context(), db.Querier, svc.l, nil, run.op, state))
		assert.Equal(t, pbmReasonAgentsNotOk, state.Reason)
		assert.Equal(t, *waiting(), state.Detail)

		_, err := db.Exec("UPDATE om_operation_steps SET status = 'failed' WHERE operation_id = $1", run.op.ID)
		require.NoError(t, err)
		assert.Nil(t, waiting(), "a refresh that ended waits for nothing")
	})
}

func TestStorageKeyChangeResumesOnceALostMemberIsRemoved(t *testing.T) {
	t.Parallel()
	db := parallelTestDB(t)
	f, reader, first := newKeyFixture(t, db)
	insertStepResult(t, db, first, pbmStorageKeyStep, models.OmStepSucceeded, pbmStepRef{})
	oldKey := pbmParamsOf(first).Keys.KeyRef
	var name string
	require.NoError(t, db.QueryRow("SELECT name FROM om_clusters WHERE id = $1", f.clusterID).Scan(&name))
	answer := func() error {
		_, err := f.svc.ConfirmStorageKeyReplaced(t.Context(), &omv1.ConfirmStorageKeyReplacedRequest{KeyRef: oldKey})
		return err
	}

	_, err := db.Exec("UPDATE om_cluster_members SET service_id = NULL WHERE id = $1", f.memberIDs[1])
	require.NoError(t, err)
	op := f.configure(t, &omv1.UpdateBackupStorageRequest{Storage: pmmStorageProto, Credentials: otherCredentials("NEW")})
	params := pbmParamsOf(op)
	require.Len(t, params.Members, 1)
	require.False(t, pbmAppliesConfig(params), "only the key changes")
	require.NoError(t, f.confirm(t, op))
	putStorageKey(t, db, op, params.Members[0], params.Keys.KeyRef)
	_, err = db.Exec("UPDATE om_operations SET status = 'running', started_at = now() - interval '20 minutes', "+
		"deadline_at = deadline_at - interval '20 minutes' WHERE id = $1", op.ID)
	require.NoError(t, err)
	op, _, err = getOperation(db.Querier, op.ID)
	require.NoError(t, err)

	kind := PbmConfigureKind(f.svc.settingsRegistry)
	require.NoError(t, acquireLocks(db.Querier, op.ID, kind.LockSet(op)))
	acquireLease(t, db.Querier, "earlier-driver")
	epoch := acquireLease(t, db.Querier, "driver")
	require.Equal(t, int64(3), epoch, "the driver is the leader that stamped the steps")
	scans := newMockBackupStateScanner(t)
	executor := &pbmStepExecutor{
		db: db, settings: f.svc.settingsRegistry, scans: scans, reader: reader, op: op, l: logrus.WithField("test", t.Name()),
	}
	run := pbmRun{pbmCluster: f.pbmCluster, op: op}
	plans := kind.Steps(op)
	refresh := plans[len(plans)-1]
	require.Equal(t, pbmRefreshStep, refresh.Step)
	for _, plan := range plans[:len(plans)-1] {
		run.step(t, db, plan, pbmStepRef{})
	}
	_, err = db.Exec("UPDATE om_operation_steps SET status = $1, finished_at = now() - interval '12 minutes' WHERE operation_id = $2",
		models.OmStepSucceeded, op.ID)
	require.NoError(t, err)

	agent := func(host string, ok bool) map[string]any { return map[string]any{"host": host, "ok": ok} }
	read := func(at time.Time, agents ...any) {
		reader.facts[params.Members[0].MemberID], reader.at[params.Members[0].MemberID] = map[string]any{factPbmHostInstalled: true}, at
		reader.facts[f.clusterID][factPbmClusterAgents], reader.at[f.clusterID] = agents, at
	}
	host := params.Members[0].Host
	started := time.Now().UTC().Add(-time.Minute)
	read(started.Add(time.Second), agent("node-x:27018", true), agent("node-gone:27018", false))
	run.step(t, db, refresh, pbmStepRef{
		RunID: "scan-1", ScanStartedAt: &started, RequestedAt: new(time.Now().Add(-pbmSettleWait - time.Second)),
		AppliedAt: new(time.Now().Add(-12 * time.Minute)), Reader: host,
	})
	scans.On("getScanRun", mock.Anything, "scan-1").Return(&scanRun{RunID: "scan-1", Status: scanRunSuccess, StartedAt: started}, nil).Once()
	outcome, err := driveRunning(t.Context(), db, op.ID, kind, executor, epoch)
	require.NoError(t, err)
	require.Equal(t, RunStepFailed, outcome)
	op, _, err = getOperation(db.Querier, op.ID)
	require.NoError(t, err)
	assert.Equal(t, pbmReasonAgentsNotOk, pbmFailureOf(db.Querier, executor.l, op).reason)
	assertStatus(t, answer(), codes.FailedPrecondition, "cluster "+name+" still uses this storage key; apply its backup settings first")

	resumed, err := resumeOperation(t.Context(), db, op, op.Version, kind)
	require.NoError(t, err)
	require.True(t, resumed)
	executor.op, _, err = getOperation(db.Querier, op.ID)
	require.NoError(t, err)
	rescan := time.Now().UTC()
	scans.On("startClusterScan", mock.Anything, f.clusterID, scanProfileManaged, refresh.idempotencyKey(op.ID, 2)+"/0", host).
		Return(&scanRun{RunID: "scan-2", Status: scanRunRunning, StartedAt: rescan}, nil).Once()
	scans.On("getScanRun", mock.Anything, "scan-2").
		Run(func(mock.Arguments) { read(rescan.Add(time.Second), agent("node-x:27018", true)) }).
		Return(&scanRun{RunID: "scan-2", Status: scanRunSuccess, StartedAt: rescan}, nil).Once()
	for _, want := range []RunOutcome{RunStepSucceeded, RunOperationSucceeded} {
		outcome, err = driveRunning(t.Context(), db, op.ID, kind, executor, epoch)
		require.NoError(t, err)
		require.Equal(t, want, outcome)
	}
	require.NoError(t, answer(), "the new key is the applied one, and no configure is open")
}

func TestStorageKeyStepSaysWhyTheClusterDidNotAnswer(t *testing.T) {
	t.Parallel()
	for reason, tc := range map[string]struct{ configure, release string }{
		"cluster_unreadable": {
			"PMM could not reach the cluster's primary; check that mongod runs on the members, then resume",
			"PMM could not reach the cluster's primary; check that mongod runs on the members",
		},
		"no_primary": {
			"the replica set has no primary; check that mongod runs on the members, then resume",
			"the replica set has no primary; check that mongod runs on the members",
		},
		"login_failed": {
			"the backup agent's user could not log in to the cluster", "the backup agent's user could not log in to the cluster",
		},
	} {
		ref := pbmStepRef{Reason: reason}
		assert.True(t, pbmKnownReason(reason))
		assert.Equal(t, tc.configure, pbmReasonDetail(ref, pbmConfigureKind, pbmParams{}))
		assert.Equal(t, "The storage key may still be on a host: "+tc.release+". Resume, or abandon this release and start again with the key kept.",
			releaseStepFailure(ref, pbmParams{}))
	}
}

func TestReleaseSaysWhatItsCheckWaitsFor(t *testing.T) {
	t.Parallel()
	const planPending = "PMM cannot find out yet what this release has to do on the hosts, and keeps trying. Check that PMM Extensions runs " +
		"and that PMM Server can reach it."
	type release struct {
		keyRelease

		op  *models.OmOperation
		get func() (*string, []string)
	}
	start := func(t *testing.T, keep bool, ago string) (release, *reform.DB) {
		t.Helper()
		db := parallelTestDB(t)
		r := release{keyRelease: newKeyRelease(t, db, models.OmSettingSourceCluster)}
		r.op = r.trigger(t, db, keep)
		_, err := db.Exec("UPDATE om_operations SET created_at = now() - $1::interval, rescan_requested_at = now() - $1::interval WHERE id = $2", ago, r.op.ID)
		require.NoError(t, err)
		clear(r.reader.at)
		r.get = func() (*string, []string) {
			resp, err := r.svc.GetOperation(t.Context(), &omv1.GetOperationRequest{OperationId: r.op.ID})
			require.NoError(t, err)
			report, err := r.svc.GetReleaseReport(t.Context(), &omv1.GetReleaseReportRequest{OperationId: r.op.ID})
			require.NoError(t, err)
			return resp.Operation.WaitingDetail, report.UnreadHosts
		}
		return r, db
	}

	t.Run("a member that has not answered is named to administrators only", func(t *testing.T) {
		t.Parallel()
		r, _ := start(t, false, "61 seconds")
		r.reader.facts[r.memberIDs[0]], r.reader.at[r.memberIDs[0]] = map[string]any{factAgentElevation: "root"}, time.Now()
		waiting, hosts := r.get()
		require.NotNil(t, waiting)
		assert.Equal(t, "Cannot remove the storage key yet: a member has not answered. Bring its host back, or cancel this release and "+
			"start again with the key kept.", *waiting)
		assert.Equal(t, []string{"node-b"}, hosts)
	})

	t.Run("nothing during the first minute", func(t *testing.T) {
		t.Parallel()
		r, _ := start(t, false, "50 seconds")
		waiting, hosts := r.get()
		assert.Nil(t, waiting)
		assert.Empty(t, hosts)
	})

	t.Run("a release that PMM cannot plan", func(t *testing.T) {
		t.Parallel()
		r, _ := start(t, true, "61 seconds")
		waiting, hosts := r.get()
		require.NotNil(t, waiting)
		assert.Equal(t, planPending, *waiting)
		assert.Empty(t, hosts)
	})

	t.Run("scans that cannot be read", func(t *testing.T) {
		t.Parallel()
		r, _ := start(t, false, "61 seconds")
		r.reader.errs[r.memberIDs[0]] = errConnectionReset
		waiting, hosts := r.get()
		require.NotNil(t, waiting)
		assert.Equal(t, planPending, *waiting)
		assert.Empty(t, hosts)
	})

	t.Run("a release that is past its check", func(t *testing.T) {
		t.Parallel()
		r, db := start(t, false, "61 seconds")
		_, err := db.Exec("UPDATE om_operations SET status = 'awaiting_confirmation' WHERE id = $1", r.op.ID)
		require.NoError(t, err)
		waiting, hosts := r.get()
		assert.Nil(t, waiting)
		assert.Empty(t, hosts)
	})
}
