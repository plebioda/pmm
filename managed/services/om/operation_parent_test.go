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

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/reform.v1"

	omv1 "github.com/percona/pmm/api/om/v1"
	"github.com/percona/pmm/managed/models"
)

func containerParent(t *testing.T, q *reform.Querier, kindName string) *models.OmOperation {
	t.Helper()
	op := &models.OmOperation{
		ID: uuid.New().String(), Kind: kindName, KindVersion: 1, Status: models.OmOperationRunning,
		Trigger: models.OmTriggerPolicy, Principal: []byte(`{}`),
	}
	require.NoError(t, q.Insert(op))
	return op
}

func childOp(t *testing.T, q *reform.Querier, parentID, clusterID, kindName string, status models.OmOperationStatus) *models.OmOperation {
	t.Helper()
	op := &models.OmOperation{
		ID: uuid.New().String(), Kind: kindName, KindVersion: 1, ClusterID: &clusterID,
		ParentOperationID: &parentID, Status: status, Trigger: models.OmTriggerPolicy, Principal: []byte(`{}`),
	}
	require.NoError(t, q.Insert(op))
	return op
}

func childStatus(t *testing.T, db *reform.DB, operationID string) string {
	t.Helper()
	var status string
	require.NoError(t, db.QueryRow("SELECT status FROM om_operations WHERE id = $1", operationID).Scan(&status))
	return status
}

func TestChildCounts(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationRolledBack)
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationCancelled)

	counts, err := childCounts(db.Querier, parent.ID)
	require.NoError(t, err)
	assert.Equal(t, ChildCounts{Succeeded: 2, Failed: 1, Cancelled: 1, Total: 4}, counts)
}

func TestContainerDerivesSucceededWhenAllChildrenSucceed(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationSucceeded), childStatus(t, db, parent.ID))
}

func TestContainerDerivesFailedWhenAChildDoesNotSucceed(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationRolledBack)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	var status string
	var errorCode *string
	require.NoError(t, db.QueryRow("SELECT status, error_code FROM om_operations WHERE id = $1", parent.ID).Scan(&status, &errorCode))
	assert.Equal(t, string(models.OmOperationFailed), status)
	require.NotNil(t, errorCode)
	assert.Equal(t, reasonChildFailed, *errorCode)
}

func TestContainerWaitsAndDoesNotCancelSiblings(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	failed := childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationFailed)
	running := childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationRunning)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationRunning), childStatus(t, db, parent.ID), "the parent waits while a child is non-terminal")
	assert.Equal(t, string(models.OmOperationFailed), childStatus(t, db, failed.ID))
	assert.Equal(t, string(models.OmOperationRunning), childStatus(t, db, running.ID), "a child failure does not cancel its siblings")
}

func TestContainerZeroChildrenSucceeds(t *testing.T) {
	db := lockTestDB(t)
	parent := containerParent(t, db.Querier, "plan")

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationSucceeded), childStatus(t, db, parent.ID), "a zero-cluster plan succeeds explicitly")
}

func TestContainerWaitsForResumableFailedChild(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationFailed)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	require.NoError(t, reg.Register(OperationKind{Kind: "child", Resumable: true}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationRunning), childStatus(t, db, parent.ID),
		"a resumable failed child keeps the plan waiting for Resume or Abandon")
}

func TestContainerFinalizesWithNonResumableFailedChild(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationFailed)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	require.NoError(t, reg.Register(OperationKind{Kind: "child", Resumable: false}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationFailed), childStatus(t, db, parent.ID),
		"a non-resumable failed child is terminal, so the plan finalizes failed")
}

func TestContainerCancelCascadesAfterApproval(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := containerParent(t, db.Querier, "plan")
	running := childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationRunning)
	require.NoError(t, acquireLocks(db.Querier, running.ID, []LockResource{{Kind: "cluster", ID: clusterID, Mode: models.OmLockExclusive}}))
	done := childOp(t, db.Querier, parent.ID, clusterID, "child", models.OmOperationSucceeded)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "plan", ClusterLess: true, ParentMode: ParentModeContainer}))
	svc := e2eService(t, db, reg)

	resp, err := svc.CancelOperation(t.Context(), &omv1.CancelOperationRequest{OperationId: parent.ID, Version: parent.Version})
	require.NoError(t, err)
	assert.Equal(t, string(models.OmOperationCancelled), resp.Operation.Status)

	assert.Equal(t, string(models.OmOperationCancelled), childStatus(t, db, running.ID), "a non-terminal child is cascade-cancelled")
	assert.Equal(t, 0, heldLocks(t, db, running.ID), "the cascade-cancelled child's locks are released")
	assert.Equal(t, string(models.OmOperationSucceeded), childStatus(t, db, done.ID), "a terminal child is left alone")
}

func TestOwningFollowOnChildStartsAfterParentReleasesLocks(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := opWithStatus(t, db.Querier, clusterID, models.OmOperationSucceeded)
	child := childOp(t, db.Querier, parent.ID, clusterID, "pbm_install", models.OmOperationQueued)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "pbm_install", Deadline: 30 * time.Minute}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	var status string
	var deadline *time.Time
	require.NoError(t, db.QueryRow("SELECT status, deadline_at FROM om_operations WHERE id = $1", child.ID).Scan(&status, &deadline))
	assert.Equal(t, string(models.OmOperationChecking), status, "a follow-on child starts once its parent succeeded and released its locks")
	assert.NotNil(t, deadline, "the started child takes its kind's deadline")
}

func TestOwningFollowOnChildStaysQueuedWhileParentHoldsLocks(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := opWithStatus(t, db.Querier, clusterID, models.OmOperationSucceeded)
	require.NoError(t, acquireLocks(db.Querier, parent.ID, []LockResource{{Kind: "cluster", ID: clusterID, Mode: models.OmLockExclusive}}))
	child := childOp(t, db.Querier, parent.ID, clusterID, "pbm_install", models.OmOperationQueued)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "pbm_install"}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationQueued), childStatus(t, db, child.ID), "a child does not start while the parent still holds its locks")
}

func TestOwningFollowOnChildCancelledWhenParentFails(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	parent := opWithStatus(t, db.Querier, clusterID, models.OmOperationRolledBack)
	child := childOp(t, db.Querier, parent.ID, clusterID, "pbm_install", models.OmOperationQueued)

	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(OperationKind{Kind: "pbm_install"}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk})
	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationCancelled), childStatus(t, db, child.ID), "a follow-on child is cancelled when its parent ends without success")
}

func TestOwningParentEnqueuesAndStartsFollowOnChild(t *testing.T) {
	db := lockTestDB(t)
	clusterID := lockCluster(t, db.Querier)
	op := runningWithLock(t, db, clusterID)

	managed := 0
	contrib := fakeContributor{managed: &managed, children: []ChildSpec{{Feature: "backup", Kind: "pbm_install"}}}
	parentKind := owningKind(func(k *OperationKind) { k.ContributesManaged = true })
	reg := NewOperationRegistry()
	require.NoError(t, reg.Register(parentKind))
	require.NoError(t, reg.Register(OperationKind{Kind: "pbm_install", Deadline: 30 * time.Minute}))
	r := newTestRunner(t, db, reg, fakeCheckProvider{}, fakeExecutorProvider{result: StepResultOk}).
		WithContributors(contributorRegistry(t, contrib))

	r.Tick(t.Context())

	assert.Equal(t, string(models.OmOperationSucceeded), childStatus(t, db, op.ID))
	assert.Equal(t, string(models.OmOperationChecking), childStatus(t, db, childOpID(op.ID, "backup", "pbm_install")),
		"the enqueued follow-on child starts in the same tick once the parent released its locks")
}
