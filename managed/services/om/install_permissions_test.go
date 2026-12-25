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
	"encoding/json"
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/reform.v1"

	"github.com/percona/pmm/agent/operations"
	"github.com/percona/pmm/managed/models"
)

const (
	helperNoGrants = `{"state":"ready","account":"pmm-agent","elevation":"sudo"}`
	helperSocket   = `{"state":"ready","account":"pmm-agent","elevation":"socket"}`
	helperStanding = `{"state":"ready","elevation":"sudo","granted":["mongodb-config","mongodb-packages","mongodb-service"]}`
)

func helperOnce(operationID string) string {
	return `{"state":"ready","elevation":"sudo","grants":[{"id":"g1","kind":"once","operation_id":"` + operationID + `"}]}`
}

func helperFacts(permissions string) map[string]any {
	facts := passingInstallFacts()
	facts[factAgentElevation] = elevationNone
	facts[factAgentPermissions] = permissions
	return facts
}

func permissionsOp(t *testing.T, params installParams) *models.OmOperation {
	t.Helper()
	encoded, err := json.Marshal(params)
	require.NoError(t, err)
	return &models.OmOperation{ID: uuid.New().String(), Kind: installKind, Status: models.OmOperationChecking, Params: encoded}
}

var approvalCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)

func TestInstallPermissionGate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	params := installParams{NodeIDs: []string{"node-a"}, Hosts: map[string]string{"node-a": "exec-a"}}

	t.Run("a node without a ready helper runs through sudo and needs no approval", func(t *testing.T) {
		t.Parallel()
		got, err := installPermissionGate(permissionsOp(t, params), map[string]map[string]any{"node-a": passingInstallFacts()}, now)
		require.NoError(t, err)
		assert.Equal(t, PermissionOutcome{}, got)
	})

	t.Run("a ready helper without grants parks the install under a new code", func(t *testing.T) {
		t.Parallel()
		op := permissionsOp(t, params)
		got, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperNoGrants)}, now)
		require.NoError(t, err)
		require.True(t, got.Pending)
		require.True(t, got.Changed)
		op.Params = got.Params
		sealed := installParamsOf(op)
		assert.Equal(t, runElevationHelperSudo, sealed.Elevation)
		req := sealed.PermissionRequests["node-a"]
		require.NotNil(t, req)
		assert.Regexp(t, approvalCode, req.Code)
		assert.Equal(t, "exec-a", req.Host)
		assert.Equal(t, installPermissionGroups, req.Missing)
		assert.Equal(t, now.Add(permissionPlanLength), req.Expires)

		again, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperNoGrants)}, now.Add(time.Minute))
		require.NoError(t, err)
		assert.Equal(t, PermissionOutcome{Pending: true, Since: req.Requested}, again, "a waiting request keeps its code and age")

		expired, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperNoGrants)}, req.Expires)
		require.NoError(t, err)
		require.True(t, expired.Changed)
		op.Params = expired.Params
		assert.NotEqual(t, req.Code, installParamsOf(op).PermissionRequests["node-a"].Code, "an expired plan is asked for again")
	})

	t.Run("a once grant for the operation lets it go on and keeps the request for the drop", func(t *testing.T) {
		t.Parallel()
		op := permissionsOp(t, params)
		parked, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperNoGrants)}, now)
		require.NoError(t, err)
		op.Params = parked.Params
		got, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperOnce(op.ID))}, now)
		require.NoError(t, err)
		assert.Equal(t, PermissionOutcome{}, got)
	})

	t.Run("a once grant for another operation does not count", func(t *testing.T) {
		t.Parallel()
		got, err := installPermissionGate(permissionsOp(t, params), map[string]map[string]any{"node-a": helperFacts(helperOnce("other"))}, now)
		require.NoError(t, err)
		assert.True(t, got.Pending)
	})

	t.Run("standing grants pass without a request and seal the helper route", func(t *testing.T) {
		t.Parallel()
		op := permissionsOp(t, params)
		got, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperStanding)}, now)
		require.NoError(t, err)
		require.False(t, got.Pending)
		require.True(t, got.Changed)
		op.Params = got.Params
		assert.Equal(t, runElevationHelperSudo, installParamsOf(op).Elevation)
		assert.Empty(t, installParamsOf(op).PermissionRequests)
	})

	t.Run("a socket helper routes through the socket", func(t *testing.T) {
		t.Parallel()
		op := permissionsOp(t, params)
		got, err := installPermissionGate(op, map[string]map[string]any{"node-a": helperFacts(helperSocket)}, now)
		require.NoError(t, err)
		op.Params = got.Params
		assert.Equal(t, runElevationHelperSocket, installParamsOf(op).PermissionRequests["node-a"].Elevation)
	})
}

func TestInstallPermissionRules(t *testing.T) {
	t.Parallel()
	params := installParams{NodeIDs: []string{"node-a", "node-b"}}

	t.Run("nodes routing root work differently block the install", func(t *testing.T) {
		t.Parallel()
		ctx := CheckContext{SubjectFacts: map[string]map[string]any{
			"node-a": passingInstallFacts(), "node-b": helperFacts(helperNoGrants),
		}}
		got := installPermissionsRule(params)(ctx)
		assert.Equal(t, RuleResult{Blocked: true, Reason: reasonPermissionsMixedRoutes, Path: "node-b"}, got)
	})

	t.Run("a data or log folder a helper host does not allow blocks the install", func(t *testing.T) {
		t.Parallel()
		const helperRoots = `{"state":"ready","elevation":"sudo","path_roots":["/var/lib/mongo","/var/log/mongo"]}`
		ctx := CheckContext{SubjectFacts: map[string]map[string]any{
			"node-a": helperFacts(helperRoots), "node-b": helperFacts(helperRoots),
		}}
		for name, tc := range map[string]struct {
			data, log string
			want      RuleResult
		}{
			"both allowed":            {"/var/lib/mongo/rs0", "/var/log/mongo/mongod.log", RuleResult{}},
			"data outside":            {"/srv/mongo", "/var/log/mongo/mongod.log", RuleResult{Blocked: true, Reason: reasonPermissionsPathRoots, Path: "node-a"}},
			"log outside":             {"/var/lib/mongo", "/srv/mongod.log", RuleResult{Blocked: true, Reason: reasonPermissionsPathRoots, Path: "node-a"}},
			"a sibling with a prefix": {"/var/lib/mongodb", "/var/log/mongo/mongod.log", RuleResult{Blocked: true, Reason: reasonPermissionsPathRoots, Path: "node-a"}},
		} {
			paths := installParams{NodeIDs: params.NodeIDs, DataPath: tc.data, LogPath: tc.log}
			assert.Equal(t, tc.want, installPathRootsRule(paths)(ctx), name)
		}

		sudo := CheckContext{SubjectFacts: map[string]map[string]any{"node-a": passingInstallFacts(), "node-b": passingInstallFacts()}}
		paths := installParams{NodeIDs: params.NodeIDs, DataPath: "/srv/mongo", LogPath: "/srv/mongod.log"}
		assert.Equal(t, RuleResult{}, installPathRootsRule(paths)(sudo), "a node without a helper has no path limits")
	})

	t.Run("a group a host admin turned off blocks the install", func(t *testing.T) {
		t.Parallel()
		withCeiling := func(group, ceiling string) map[string]any {
			return helperFacts(`{"state":"ready","elevation":"sudo","ceilings":{"` + group + `":"` + ceiling + `"}}`)
		}
		rule := groupsOffRule(installTargets(params), installPermissionGroups)
		off := CheckContext{SubjectFacts: map[string]map[string]any{
			"node-a": withCeiling("mongodb-packages", "host"), "node-b": withCeiling("mongodb-packages", "off"),
		}}
		assert.Equal(t, RuleResult{Blocked: true, Reason: reasonPermissionsOff, Path: "node-b"}, rule(off))
		unneeded := CheckContext{SubjectFacts: map[string]map[string]any{
			"node-a": withCeiling("mongodb-remove", "off"), "node-b": withCeiling("mongodb-remove", "off"),
		}}
		assert.Equal(t, RuleResult{}, rule(unneeded), "an install does not need the remove group")
	})

	t.Run("the elevation rule skips a node whose helper does the root work", func(t *testing.T) {
		t.Parallel()
		ctx := CheckContext{SubjectFacts: map[string]map[string]any{
			"node-a": helperFacts(helperNoGrants), "node-b": helperFacts(helperNoGrants),
		}}
		assert.Equal(t, RuleResult{}, installPermissionsRule(params)(ctx))
		assert.Equal(t, RuleResult{}, installElevationRule(params)(ctx))
	})

	t.Run("the elevation rule still blocks a node without a helper that cannot elevate", func(t *testing.T) {
		t.Parallel()
		blocked := passingInstallFacts()
		blocked[factAgentElevation] = elevationNone
		ctx := CheckContext{SubjectFacts: map[string]map[string]any{"node-a": passingInstallFacts(), "node-b": blocked}}
		assert.Equal(t, RuleResult{Blocked: true, Reason: elevationReasonCannotElevate, Path: "node-b"}, installElevationRule(params)(ctx))
	})
}

func TestInstallPermissionPlanIsOneTheHelperAccepts(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	for _, version := range []string{"6.0", "7.0", "8.0.4"} {
		params := installParams{MongoDBVersion: version, DataPath: "/var/lib/mongo", LogPath: "/var/log/mongodb/mongod.log"}
		req := &permissionRequest{Host: "exec-a", Code: "7Q4M-2KXD", Requested: now, Expires: now.Add(permissionPlanLength)}
		planned, err := permissionPlanFor(permissionsOp(t, params), "node-a", req)
		require.NoError(t, err)
		assert.Equal(t, installKind, planned.OperationKind)
		encoded, err := json.Marshal(planned)
		require.NoError(t, err)
		plan := operations.Plan{}
		require.NoError(t, operations.DecodeStrict(encoded, &plan))
		require.NoError(t, operations.ValidatePlan(&plan, now), version)
	}
	assert.Equal(t, "psmdb-80", psmdbChannel("8.0.4"))
}

type fakePermissionStepper struct {
	steps []extensionsPermissionStepRequest
}

func (f *fakePermissionStepper) permissionStep(ctx context.Context, req extensionsPermissionStepRequest) (string, error) {
	// The runner has no caller, so a step that does not go out as PMM's own service call is refused.
	if marked, _ := ctx.Value(serviceCallKey{}).(bool); !marked {
		return "", errors.New("a permission step without the service credential")
	}
	f.steps = append(f.steps, req)
	return "1", nil
}

func TestInstallPlanStartsMongodOnce(t *testing.T) {
	uses := map[string]int{}
	for _, a := range installPlanActions(installParams{MongoDBVersion: "8.0", DataPath: "/var/lib/mongo", LogPath: "/var/log/mongodb/mongod.log"}) {
		uses[a.Action] = a.Max
	}
	assert.Equal(t, planStepUses, uses["config.write"])
	assert.Equal(t, planStepUses, uses["service.restart"])
}

func TestInstallDriverParksUntilTheHostApproves(t *testing.T) {
	db := lockTestDB(t)
	reg := installRegistry(t)
	op := checkingInstallOp(t, db, "node-a")
	reader := installFactReader(map[string]map[string]any{"node-a": helperFacts(helperNoGrants)})
	stepper := &fakePermissionStepper{}
	runner := newTestRunner(t, db, reg, newFactCheckProvider(reader), fakeExecutorProvider{result: StepResultOk}).WithPermissions(stepper)

	runner.Tick(t.Context())

	state, _ := opStatus(t, db, op.ID)
	require.Equal(t, string(models.OmOperationAwaitingPermissions), state)
	parked := reloadOp(t, db, op.ID)
	req := installParamsOf(parked).PermissionRequests["node-a"]
	require.NotNil(t, req)
	require.Len(t, stepper.steps, 1, "the sweep leaves the plan on the host once")
	assert.Equal(t, permissionStepRequest, stepper.steps[0].Kind)
	assert.Equal(t, "exec-node-a", stepper.steps[0].Target)
	assert.Equal(t, runElevationHelperSudo, stepper.steps[0].Elevation)
	assert.Equal(t, req.Code, stepper.steps[0].Plan.Code)
	assert.Equal(t, op.ID, stepper.steps[0].Plan.OperationID)

	runner.Tick(t.Context())
	state, _ = opStatus(t, db, op.ID)
	assert.Equal(t, string(models.OmOperationAwaitingPermissions), state, "nothing runs while the approval is pending")
	assert.Len(t, stepper.steps, 1, "a sent plan is not sent again")

	reader.facts["node-a"] = helperFacts(helperOnce(op.ID))
	runner.Tick(t.Context())
	runner.Tick(t.Context())

	state, _ = opStatus(t, db, op.ID)
	require.Equal(t, string(models.OmOperationSucceeded), state)
	assert.Equal(t, runElevationHelperSudo, installParamsOf(reloadOp(t, db, op.ID)).Elevation)
	require.Len(t, stepper.steps, 2)
	assert.Equal(t, extensionsPermissionStepRequest{
		Kind: permissionStepDrop, Target: "exec-node-a", Elevation: runElevationHelperSudo,
		OperationID: op.ID, Codes: []string{req.Code},
	}, stepper.steps[1], "the once grant is dropped when the install ends")
	assert.True(t, installParamsOf(reloadOp(t, db, op.ID)).PermissionsDropped)

	runner.Tick(t.Context())
	assert.Len(t, stepper.steps, 2, "a dropped grant is not dropped again")
}

func TestPermissionsRecheckGap(t *testing.T) {
	t.Parallel()
	for waited, gap := range map[time.Duration]time.Duration{
		0: 30 * time.Second, 2 * time.Minute: 30 * time.Second, 4 * time.Minute: time.Minute,
		8 * time.Minute: 2 * time.Minute, time.Hour: 2 * time.Minute,
	} {
		assert.Equal(t, gap, permissionsRecheckGap(waited), "waited %s", waited)
	}
}

func parkedInstall(t *testing.T, db *reform.DB, reader *fakeFactReader, scans *fakeScanRequester) (*Runner, *models.OmOperation) {
	t.Helper()
	op := checkingInstallOp(t, db, "node-a")
	runner := NewRunner(db, logrus.WithField("test", t.Name()), installRegistry(t), newFactCheckProvider(reader),
		fakeExecutorProvider{result: StepResultOk}, scans, nil)
	runner.Tick(t.Context())
	parked := reloadOp(t, db, op.ID)
	require.Equal(t, models.OmOperationAwaitingPermissions, parked.Status)
	return runner, parked
}

func TestParkedInstallScansOneAtATime(t *testing.T) {
	db := lockTestDB(t)
	reader := installFactReader(map[string]map[string]any{"node-a": helperFacts(helperNoGrants)})
	scans := &fakeScanRequester{}
	runner, parked := parkedInstall(t, db, reader, scans)

	runner.Tick(t.Context())
	assert.Empty(t, scans.requests, "a fresh scan stands for the first gap")
	assert.Nil(t, reloadOp(t, db, parked.ID).RescanRequestedAt)

	reader.at["node-a"] = time.Now().Add(-time.Minute)
	runner.Tick(t.Context())
	asked := reloadOp(t, db, parked.ID)
	require.NotNil(t, asked.RescanRequestedAt)
	assert.Equal(t, parked.Version, asked.Version, "asking for a scan keeps the version Cancel and Re-check send")

	runner.Tick(t.Context())
	runner.Tick(t.Context())
	require.Len(t, scans.requests, 2)
	assert.Equal(t, scans.requests[0], scans.requests[1], "a scan that has not landed is asked for under its key")

	reader.at["node-a"] = time.Now()
	runner.Tick(t.Context())
	assert.Nil(t, reloadOp(t, db, parked.ID).RescanRequestedAt, "a landed scan clears the request")
	runner.Tick(t.Context())
	assert.Len(t, scans.requests, 2, "the next scan waits for the gap")
}

func TestParkedInstallAsksAgainForAScanThatNeverLanded(t *testing.T) {
	db := lockTestDB(t)
	reader := installFactReader(map[string]map[string]any{"node-a": helperFacts(helperNoGrants)})
	scans := &fakeScanRequester{}
	runner, parked := parkedInstall(t, db, reader, scans)
	_, err := db.Exec("UPDATE om_operations SET rescan_requested_at = now() - interval '6 minutes' WHERE id = $1", parked.ID)
	require.NoError(t, err)
	reader.at["node-a"] = time.Now().Add(-7 * time.Minute)
	stale := reloadOp(t, db, parked.ID)
	_, err = requestRescan(stale, scans)
	require.NoError(t, err)

	runner.Tick(t.Context())
	retried := reloadOp(t, db, parked.ID)
	require.NotNil(t, retried.RescanRequestedAt)
	assert.WithinDuration(t, time.Now(), *retried.RescanRequestedAt, time.Minute)

	runner.Tick(t.Context())
	require.Len(t, scans.requests, 2)
	assert.NotEqual(t, scans.requests[0], scans.requests[1], "the retry asks under a new key")
	assert.Equal(t, models.OmOperationAwaitingPermissions, reloadOp(t, db, parked.ID).Status)
}

func TestPlannedRunCarriesTheRoute(t *testing.T) {
	t.Parallel()
	op := permissionsOp(t, installParams{
		NodeIDs: []string{"node-a"}, Hosts: map[string]string{"node-a": "exec-a"},
		Elevation: runElevationHelperSocket,
	})
	run := (&installStepExecutor{op: op}).plannedRun("key-1")
	assert.Equal(t, runElevationHelperSocket, run.Elevation)
	assert.Equal(t, op.ID, run.OperationID)

	legacy := permissionsOp(t, installParams{NodeIDs: []string{"node-a"}})
	assert.Equal(t, runElevationSudo, (&installStepExecutor{op: legacy}).plannedRun("key-2").Elevation)
}

func TestRecheckPermissions(t *testing.T) {
	db := lockTestDB(t)
	op := checkingInstallOp(t, db, "node-a")
	params := installParamsOf(op)
	params.PermissionRequests = map[string]*permissionRequest{"node-a": {Host: "exec-node-a", Code: "7Q4M-2KXD", Sent: true}}
	encoded, err := json.Marshal(params)
	require.NoError(t, err)
	_, err = db.Exec("UPDATE om_operations SET status = 'awaiting_permissions', params = $1 WHERE id = $2", encoded, op.ID)
	require.NoError(t, err)
	op = reloadOp(t, db, op.ID)

	moved, err := recheckPermissions(t.Context(), db, op, op.Version+1)
	require.NoError(t, err)
	assert.False(t, moved, "a stale version does not re-check")

	moved, err = recheckPermissions(t.Context(), db, op, op.Version)
	require.NoError(t, err)
	require.True(t, moved)
	rechecked := reloadOp(t, db, op.ID)
	assert.Equal(t, op.Version+1, rechecked.Version)
	assert.NotNil(t, rechecked.RescanRequestedAt)
	assert.False(t, installParamsOf(rechecked).PermissionRequests["node-a"].Sent, "every plan is sent again")
}

func reloadOp(t *testing.T, db *reform.DB, operationID string) *models.OmOperation {
	t.Helper()
	row, err := db.FindByPrimaryKeyFrom(models.OmOperationTable, operationID)
	require.NoError(t, err)
	return row.(*models.OmOperation)
}
