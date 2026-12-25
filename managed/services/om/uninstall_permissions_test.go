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

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/percona/pmm/agent/operations"
	"github.com/percona/pmm/managed/models"
)

const helperRemoveGranted = `{"state":"ready","elevation":"sudo","granted":["mongodb-service","mongodb-remove"]}`

func helperUninstallParams() uninstallParams {
	return uninstallParams{
		ClusterID: "cluster-1", ClusterName: "rs-orders", InstallRunID: "run-7",
		Members: []uninstallMember{{
			MemberID: "member-a", Host: "exec-a", NodeID: "node-a",
			DataPath: "/var/lib/mongo", LogPath: "/var/log/mongodb/mongod.log",
		}},
	}
}

func helperUninstallOp(t *testing.T, params uninstallParams) *models.OmOperation {
	t.Helper()
	encoded, err := json.Marshal(params)
	require.NoError(t, err)
	return &models.OmOperation{ID: uuid.New().String(), Kind: uninstallKind, Status: models.OmOperationChecking, Params: encoded}
}

func TestUninstallPermissionGate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	t.Run("a member without a ready helper runs through sudo and needs no approval", func(t *testing.T) {
		t.Parallel()
		got, err := uninstallPermissionGate(helperUninstallOp(t, helperUninstallParams()),
			map[string]map[string]any{"member-a": passingUninstallFacts()}, now)
		require.NoError(t, err)
		assert.Equal(t, PermissionOutcome{}, got)
	})

	t.Run("a ready helper without grants parks the uninstall under the member's node", func(t *testing.T) {
		t.Parallel()
		op := helperUninstallOp(t, helperUninstallParams())
		got, err := uninstallPermissionGate(op, map[string]map[string]any{"member-a": {factAgentPermissions: helperNoGrants}}, now)
		require.NoError(t, err)
		require.True(t, got.Pending)
		require.True(t, got.Changed)
		op.Params = got.Params

		sealed := uninstallParamsOf(op)
		assert.Equal(t, runElevationHelperSudo, sealed.Elevation)
		req := sealed.PermissionRequests["node-a"]
		require.NotNil(t, req)
		assert.Equal(t, "exec-a", req.Host)
		assert.Equal(t, uninstallPermissionGroups, req.Missing)
		assert.Regexp(t, approvalCode, req.Code)
		assert.Equal(t, "rs-orders", sealed.ClusterName, "the rest of the sealed plan is kept")
		require.Len(t, sealed.Members, 1)
		assert.Equal(t, "/var/lib/mongo", sealed.Members[0].DataPath)
	})

	t.Run("a once grant for this uninstall lets it go on", func(t *testing.T) {
		t.Parallel()
		op := helperUninstallOp(t, helperUninstallParams())
		parked, err := uninstallPermissionGate(op, map[string]map[string]any{"member-a": {factAgentPermissions: helperNoGrants}}, now)
		require.NoError(t, err)
		op.Params = parked.Params
		got, err := uninstallPermissionGate(op, map[string]map[string]any{"member-a": {factAgentPermissions: helperOnce(op.ID)}}, now)
		require.NoError(t, err)
		assert.False(t, got.Pending)
	})

	t.Run("an install grant does not cover removal", func(t *testing.T) {
		t.Parallel()
		got, err := uninstallPermissionGate(helperUninstallOp(t, helperUninstallParams()),
			map[string]map[string]any{"member-a": {factAgentPermissions: helperStanding}}, now)
		require.NoError(t, err)
		require.True(t, got.Pending)
		op := &models.OmOperation{Params: got.Params}
		assert.Equal(t, []string{"mongodb-remove"}, uninstallParamsOf(op).PermissionRequests["node-a"].Missing)
	})

	t.Run("standing service and remove grants need no approval", func(t *testing.T) {
		t.Parallel()
		got, err := uninstallPermissionGate(helperUninstallOp(t, helperUninstallParams()),
			map[string]map[string]any{"member-a": {factAgentPermissions: helperRemoveGranted}}, now)
		require.NoError(t, err)
		assert.False(t, got.Pending)
		assert.True(t, got.Changed, "the helper route is sealed")
	})
}

func TestUninstallElevationRule(t *testing.T) {
	t.Parallel()
	params := helperUninstallParams()
	rule := uninstallElevationRule(params)
	cannot := RuleResult{Blocked: true, Reason: uninstallReasonCannotElevate, Path: factCanElevate}

	tests := []struct {
		name string
		ctx  CheckContext
		want RuleResult
	}{
		{
			name: "a sudo member that can become root passes",
			ctx:  CheckContext{Facts: map[string]any{factCanElevate: true}, SubjectFacts: map[string]map[string]any{"member-a": {}}},
			want: RuleResult{},
		},
		{
			name: "a sudo member that cannot become root is refused",
			ctx:  CheckContext{Facts: map[string]any{factCanElevate: false}, SubjectFacts: map[string]map[string]any{"member-a": {}}},
			want: cannot,
		},
		{
			name: "a member whose helper does the root work needs no sudo",
			ctx: CheckContext{
				Facts:        map[string]any{factCanElevate: false},
				SubjectFacts: map[string]map[string]any{"member-a": {factAgentPermissions: helperNoGrants}},
			},
			want: RuleResult{},
		},
		{
			name: "a helper that is not ready reads as sudo",
			ctx: CheckContext{
				Facts:        map[string]any{factCanElevate: false},
				SubjectFacts: map[string]map[string]any{"member-a": {factAgentPermissions: `{"state":"absent"}`}},
			},
			want: cannot,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, rule(tt.ctx))
		})
	}
}

func TestUninstallBlocksMixedRoutes(t *testing.T) {
	t.Parallel()
	params := helperUninstallParams()
	params.Members = append(params.Members, uninstallMember{MemberID: "member-b", Host: "exec-b", NodeID: "node-b", DataPath: "/var/lib/mongo"})
	ctx := CheckContext{
		Facts: map[string]any{factMarkerPresent: true, factHostReachable: true, factCanElevate: true},
		SubjectFacts: map[string]map[string]any{
			"member-a": {factAgentPermissions: helperNoGrants},
			"member-b": {},
		},
	}
	got := runBlockingRules(uninstallReadinessCheckSet(helperUninstallOp(t, params)), ctx)
	assert.Equal(t, RuleResult{Blocked: true, Reason: reasonPermissionsMixedRoutes, Path: "node-b"}, got)
}

func TestUninstallPermissionPlanIsOneTheHelperAccepts(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	op := helperUninstallOp(t, helperUninstallParams())
	req := &permissionRequest{Host: "exec-a", Code: "7Q4M-2KXD", Requested: now, Expires: now.Add(permissionPlanLength)}

	planned, err := permissionPlanFor(op, "node-a", req)
	require.NoError(t, err)
	assert.Equal(t, uninstallKind, planned.OperationKind)
	removals := map[string]bool{}
	for _, action := range planned.Actions {
		if action.Action == "remove.data" {
			removals[action.Args["path"]] = true
		}
	}
	assert.Equal(t, map[string]bool{"/var/lib/mongo": true, "/var/log/mongodb": true}, removals)

	encoded, err := json.Marshal(planned)
	require.NoError(t, err)
	plan := operations.Plan{}
	require.NoError(t, operations.DecodeStrict(encoded, &plan))
	require.NoError(t, operations.ValidatePlan(&plan, now))

	_, err = permissionPlanFor(&models.OmOperation{Kind: importKind}, "node-a", req)
	require.EqualError(t, err, "a import operation has no permission plan")
}

func TestWithPermissionsKeepsTheOtherParams(t *testing.T) {
	t.Parallel()
	perms := operationPermissions{
		Elevation:          runElevationHelperSudo,
		PermissionRequests: map[string]*permissionRequest{"node-a": {Host: "exec-a", Code: "7Q4M-2KXD"}},
	}
	written, err := withPermissions([]byte(`{"cluster_id":"cluster-1","elevation":"sudo","permissions_dropped":true}`), perms)
	require.NoError(t, err)

	got := map[string]any{}
	require.NoError(t, json.Unmarshal(written, &got))
	assert.Equal(t, "cluster-1", got["cluster_id"])
	assert.Equal(t, runElevationHelperSudo, got["elevation"])
	assert.NotContains(t, got, "permissions_dropped", "a cleared field is removed")
	assert.Contains(t, got, "permission_requests")

	_, err = withPermissions([]byte(`[]`), perms)
	require.ErrorContains(t, err, "failed to read the operation params")
}

func TestUnrecordedInstallRule(t *testing.T) {
	t.Parallel()
	rule := unrecordedInstallRule(uninstallTargets(helperUninstallParams()))
	for name, tc := range map[string]struct {
		facts string
		want  RuleResult
	}{
		"a helper with a record": {`{"state":"ready","elevation":"sudo"}`, RuleResult{}},
		"a helper without one": {
			`{"state":"ready","elevation":"sudo","unrecorded":true}`,
			RuleResult{Blocked: true, Reason: reasonPermissionsUnrecorded, Path: "node-a"},
		},
		"no helper": {`{"state":"absent","unrecorded":true}`, RuleResult{}},
	} {
		ctx := CheckContext{SubjectFacts: map[string]map[string]any{"member-a": {factAgentPermissions: tc.facts}}}
		assert.Equal(t, tc.want, rule(ctx), name)
	}
}

func TestOperationStepKept(t *testing.T) {
	t.Parallel()
	result := []byte(`{"submission_id":"sub-1","detail":"/srv/log was there before"}`)
	step := &models.OmOperationStep{Step: uninstallRemoveStep, Status: models.OmStepSucceeded, Result: result}
	assert.Equal(t, "/srv/log was there before", operationStepToProto(step).GetKept())

	step.Status = models.OmStepFailed
	assert.Nil(t, operationStepToProto(step).Kept, "a failure's detail stays withheld")

	step = &models.OmOperationStep{Step: uninstallRemoveStep, Status: models.OmStepSucceeded, Result: []byte(`{"submission_id":"sub-1"}`)}
	assert.Nil(t, operationStepToProto(step).Kept)
}
