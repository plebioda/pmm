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
	"testing"
	"time"

	"github.com/google/uuid"
	v1 "github.com/prometheus/client_golang/api/prometheus/v1"
	"github.com/prometheus/common/model"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/reform.v1"

	omv1 "github.com/percona/pmm/api/om/v1"
	"github.com/percona/pmm/managed/models"
)

func TestBuildCreateUserCommandIsIdempotent(t *testing.T) {
	cmd := buildCreateUserCommand("pmm_automation", "s3cr3t-pwd", []extensionsRoleSpec{{Role: "root", DB: "admin"}})
	assert.Contains(t, cmd, "getUser(user)", "the command checks for an existing user")
	assert.Contains(t, cmd, "updateUser", "a lingering automation user has its password reset, not a silent no-op")
	assert.Contains(t, cmd, "createUser", "a missing automation user is created")
	assert.Contains(t, cmd, `"pmm_automation"`)
	assert.Contains(t, cmd, `"s3cr3t-pwd"`)
	assert.Contains(t, cmd, `{role: "root", db: "admin"}`)
}

func addMongoDBMember(t *testing.T, db *reform.DB, name, host, cluster, replicaSet string) *models.Service {
	t.Helper()
	node, err := models.CreateNode(db.Querier, models.GenericNodeType, &models.CreateNodeParams{NodeName: name + "-node", Address: host})
	require.NoError(t, err)
	bind := "127.0.0.1"
	port := uint16(27017)
	service, err := models.AddNewService(db.Querier, models.MongoDBServiceType, &models.AddDBMSServiceParams{
		ServiceName: name, NodeID: node.NodeID, Address: &bind, Port: &port,
		Cluster: cluster, ReplicationSet: replicaSet,
	})
	require.NoError(t, err)
	return service
}

func TestDiscoverReplicaSetMembers(t *testing.T) {
	db := lockTestDB(t)
	seed := addMongoDBMember(t, db, "mongo-0", "10.0.0.1", "c1", "rs0")
	addMongoDBMember(t, db, "mongo-1", "10.0.0.2", "c1", "rs0")
	addMongoDBMember(t, db, "mongo-2", "10.0.0.3", "c1", "rs0")
	addMongoDBMember(t, db, "other", "10.0.0.9", "c1", "rs1")

	var members []importMember
	var replicaSetName string
	require.NoError(t, db.InTransactionContext(t.Context(), nil, func(tx *reform.TX) error {
		var err error
		members, replicaSetName, err = discoverReplicaSetMembers(tx, seed.ServiceID)
		return err
	}))

	assert.Equal(t, "rs0", replicaSetName)
	require.Len(t, members, 3, "the three members of the seed's replica set, not the member of the other set")
	hosts := make([]string, 0, len(members))
	memberIDs := make([]int32, 0, len(members))
	for _, member := range members {
		hosts = append(hosts, member.Host)
		memberIDs = append(memberIDs, member.RSMemberID)
		require.NotNil(t, member.ServiceID)
		require.NotNil(t, member.NodeID)
		assert.NotEmpty(t, member.MemberID)
	}
	assert.ElementsMatch(t, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, hosts)
	assert.ElementsMatch(t, []int32{0, 1, 2}, memberIDs,
		"each member needs a distinct rs_member_id, or the live-member unique index rejects the second insert")
}

func TestDiscoverReplicaSetMembersRefusesAnUnlabelledSeed(t *testing.T) {
	db := lockTestDB(t)
	seed := addMongoDBMember(t, db, "lonely", "10.0.0.1", "", "")

	err := db.InTransactionContext(t.Context(), nil, func(tx *reform.TX) error {
		_, _, discoverErr := discoverReplicaSetMembers(tx, seed.ServiceID)
		return discoverErr
	})
	require.Error(t, err, "a seed with no replica-set label cannot be expanded into members")
}

// emptyVM answers every query with no series.
type emptyVM struct{}

func (emptyVM) Query(context.Context, string, time.Time, ...v1.Option) (model.Value, v1.Warnings, v1.Infos, error) {
	return model.Vector{}, nil, nil, nil
}

func importTriggerService(t *testing.T, db *reform.DB) *Service {
	t.Helper()
	return &Service{db: db, vmClient: emptyVM{}, l: logrus.WithField("test", t.Name())}
}

func TestImportReusesTheRecordedClusterRows(t *testing.T) {
	releasedCluster := func(t *testing.T) (*reform.DB, managedCluster, *models.Service) {
		t.Helper()
		db := lockTestDB(t)
		fixture := newManagedCluster(t, db, models.OmClusterInstalled)
		_, err := db.Exec("UPDATE om_clusters SET status = 'monitored' WHERE id = $1", fixture.clusterID)
		require.NoError(t, err)
		seed := addMongoDBMember(t, db, "mongo-0", "node-a", "c1", "rs0")
		addMongoDBMember(t, db, "mongo-1", "node-b", "c1", "rs0")
		_, err = db.Exec("UPDATE om_cluster_members SET service_id = $1 WHERE id = $2", seed.ServiceID, fixture.memberIDs[0])
		require.NoError(t, err)
		return db, fixture, seed
	}

	t.Run("the confirm locks the recorded members and the step targets the recorded replica set", func(t *testing.T) {
		db, fixture, seed := releasedCluster(t)
		resp, err := importTriggerService(t, db).TriggerImport(t.Context(), &omv1.TriggerImportRequest{SeedServiceId: seed.ServiceID, AdminUsername: "admin"})
		require.NoError(t, err)
		op, _, err := getOperation(db.Querier, resp.OperationId)
		require.NoError(t, err)

		kind := ImportKind()
		notStale := func(*reform.TX) (bool, error) { return false, nil }
		outcome, err := startGate(t.Context(), db, op, models.OmOperationChecking, 1, nil, kind, nil, notStale)
		require.NoError(t, err)
		assert.Equal(t, StartedRunning, outcome)

		locked := make([]string, 0, 2)
		for _, lock := range kind.LockSet(op) {
			locked = append(locked, lock.ID)
		}
		assert.ElementsMatch(t, fixture.memberIDs, locked)

		plans := kind.Steps(op)
		require.Len(t, plans, 1)
		assert.Equal(t, fixture.replicaSetID, plans[0].TargetID)
		require.NoError(t, db.Insert(&models.OmOperationStep{
			ID: uuid.New().String(), OperationID: op.ID, TargetKind: plans[0].TargetKind, TargetID: plans[0].TargetID,
			Phase: plans[0].Phase, Step: plans[0].Step, Attempt: 1, IdempotencyKey: uuid.New().String(),
			Status: models.OmStepPlanned,
		}))
	})

	t.Run("a member the cluster does not record refuses the import", func(t *testing.T) {
		db, _, seed := releasedCluster(t)
		addMongoDBMember(t, db, "mongo-2", "node-c", "c1", "rs0")
		_, err := importTriggerService(t, db).TriggerImport(t.Context(), &omv1.TriggerImportRequest{SeedServiceId: seed.ServiceID, AdminUsername: "admin"})
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	})
}
