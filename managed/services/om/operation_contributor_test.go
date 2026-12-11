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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// fakeContributor records which phases ran and returns what a test seeds, optionally failing a phase
// after a stray write so a test can prove the savepoint rolled it back.
type fakeContributor struct {
	NoopContributor
	managed  *int
	released *int
	teardown *int
	children []ChildSpec
	steps    []StepSpec
	failWith error
}

func (f fakeContributor) OnManaged(_ context.Context, tx *reform.TX, op *models.OmOperation) ([]ChildSpec, error) {
	*f.managed++
	if f.failWith != nil {
		var raised bool
		err := tx.QueryRow(
			"SELECT om_attention_upsert($1::uuid, 'drift', 'cluster', $1::uuid, 'contrib-wrote', '{}'::jsonb, '{}'::jsonb, now())",
			*op.ClusterID).Scan(&raised)
		if err != nil {
			return nil, err
		}
		return nil, f.failWith
	}
	return f.children, nil
}

func (f fakeContributor) TeardownSteps(_ context.Context, _ *models.OmOperation) ([]StepSpec, error) {
	*f.teardown++
	return f.steps, nil
}

func (f fakeContributor) OnReleased(_ context.Context, tx *reform.TX, op *models.OmOperation) error {
	*f.released++
	var raised bool
	return tx.QueryRow(
		"SELECT om_attention_upsert($1::uuid, 'drift', 'cluster', $1::uuid, 'released', '{}'::jsonb, '{}'::jsonb, now())",
		*op.ClusterID).Scan(&raised)
}

func contributorRegistry(t *testing.T, c OperationContributor) *ContributorRegistry {
	t.Helper()
	reg := NewContributorRegistry()
	require.NoError(t, reg.Register("backup", c))
	return reg
}

func owningKind(configure func(*OperationKind)) OperationKind {
	kind := OperationKind{
		Kind: "test",
		LockSet: func(op *models.OmOperation) []LockResource {
			return []LockResource{{Kind: "cluster", ID: *op.ClusterID, Mode: models.OmLockExclusive}}
		},
		Steps: func(op *models.OmOperation) []StepPlan {
			return []StepPlan{{Phase: "run", Step: "apply", TargetKind: models.OmStepTargetRun, TargetID: op.ID}}
		},
	}
	if configure != nil {
		configure(&kind)
	}
	return kind
}

func registryWith(t *testing.T, kind OperationKind) *OperationRegistry {
	t.Helper()
	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(kind))
	return reg
}

func TestContributorOnManagedEnqueuesChildren(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	managed := 0
	contrib := fakeContributor{managed: &managed, children: []ChildSpec{{Feature: "backup", Kind: "pbm_install"}}}
	kind := owningKind(func(k *OperationKind) { k.ContributesManaged = true })
	r := newTestRunner(t, db, registryWith(t, kind), fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", op.ID).Scan(&status))
	assert.Equal(t, string(models.OmOperationSucceeded), status)
	assert.Equal(t, 1, managed, "OnManaged ran once in the success transaction")

	var childStatus, childKind, childParent string
	require.NoError(t, db.QueryRow(
		"SELECT status, kind, parent_operation_id FROM om_operations WHERE id = $1",
		childOpID(op.ID, "backup", "pbm_install")).Scan(&childStatus, &childKind, &childParent))
	assert.Equal(t, string(models.OmOperationQueued), childStatus, "the follow-on child is created queued")
	assert.Equal(t, "pbm_install", childKind)
	assert.Equal(t, op.ID, childParent)
}

func TestContributorOnManagedFailureIsIsolated(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	managed := 0
	contrib := fakeContributor{managed: &managed, failWith: errors.New("contributor boom")}
	kind := owningKind(func(k *OperationKind) { k.ContributesManaged = true })
	r := newTestRunner(t, db, registryWith(t, kind), fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", op.ID).Scan(&status))
	assert.Equal(t, string(models.OmOperationSucceeded), status, "the parent still succeeds despite a failed contributor")

	var stray int
	require.NoError(t, db.QueryRow(
		"SELECT count(*) FROM om_attention WHERE cluster_id = $1 AND reason = 'drift'", clusterID).Scan(&stray))
	assert.Equal(t, 0, stray, "the failed contributor's write is rolled back to its savepoint")

	var warned int
	require.NoError(t, db.QueryRow(
		"SELECT count(*) FROM om_attention WHERE cluster_id = $1 AND reason = $2 AND path = 'backup' AND resolved_at IS NULL",
		clusterID, AttentionContributorFailed).Scan(&warned))
	assert.Equal(t, 1, warned, "a warning attention names the failed feature")

	var linkedOp string
	require.NoError(t, db.QueryRow(
		"SELECT detail->>'operation_id' FROM om_attention WHERE cluster_id = $1 AND reason = $2 AND path = 'backup'",
		clusterID, AttentionContributorFailed).Scan(&linkedOp))
	assert.Equal(t, op.ID, linkedOp, "the warning links the parent operation for the cluster page, with no error text")
}

func TestContributorTeardownStepsRunAsParentSteps(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	teardown := 0
	contrib := fakeContributor{teardown: &teardown, steps: []StepSpec{
		{Feature: "backup", Phase: "teardown", Step: "pitr_off", TargetKind: models.OmStepTargetRun, TargetID: op.ID},
	}}
	kind := owningKind(func(k *OperationKind) { k.ContributesTeardown = true })
	r := newTestRunner(t, db, registryWith(t, kind), fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", op.ID).Scan(&status))
	assert.Equal(t, string(models.OmOperationSucceeded), status)

	var teardownStep int
	require.NoError(t, db.QueryRow(
		"SELECT count(*) FROM om_operation_steps WHERE operation_id = $1 AND phase = 'teardown' AND step = 'pitr_off' AND status = 'succeeded'",
		op.ID).Scan(&teardownStep))
	assert.Equal(t, 1, teardownStep, "the contributor teardown step dispatched as a step of the parent")
	assert.Positive(t, teardown, "TeardownSteps was consulted")
}

func TestContributorTeardownStepFailureFailsTheParent(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	teardown := 0
	contrib := fakeContributor{teardown: &teardown, steps: []StepSpec{
		{Feature: "backup", Phase: "teardown", Step: "pitr_off", TargetKind: models.OmStepTargetRun, TargetID: op.ID},
	}}
	kind := owningKind(func(k *OperationKind) {
		k.ContributesTeardown = true
		k.Resumable = true
	})
	r := newTestRunner(t, db, registryWith(t, kind), fakeCheckProvider{}, fakeExecutorProvider{result: StepResultFailed}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", op.ID).Scan(&status))
	assert.Equal(t, string(models.OmOperationFailed), status, "a failed teardown step fails the operation, resumable")
	assert.Equal(t, 1, heldLocks(t, db, op.ID), "a resumable failure keeps the parent's locks")
}

func TestContributorOnReleasedRunsInSuccessTx(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	released := 0
	contrib := fakeContributor{released: &released}
	kind := owningKind(func(k *OperationKind) { k.ContributesReleased = true })
	r := newTestRunner(t, db, registryWith(t, kind), fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", op.ID).Scan(&status))
	assert.Equal(t, string(models.OmOperationSucceeded), status)
	assert.Equal(t, 1, released, "OnReleased ran once in the success transaction")

	var kept int
	require.NoError(t, db.QueryRow(
		"SELECT count(*) FROM om_attention WHERE cluster_id = $1 AND path = 'released'", clusterID).Scan(&kept))
	assert.Equal(t, 1, kept, "OnReleased's write commits with the parent")
}

func TestContributorRegistryRejectsDuplicateFeature(t *testing.T) {
	t.Parallel()
	reg := NewContributorRegistry()
	require.NoError(t, reg.Register("backup", NoopContributor{}))
	require.Error(t, reg.Register("backup", NoopContributor{}))
	require.Error(t, reg.Register("", NoopContributor{}))
}
