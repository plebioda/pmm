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
	"path"
	"slices"
	"time"

	"github.com/percona/pmm/managed/models"
)

// uninstallPermissionGroups are the helper groups a teardown needs: stopping mongod, then removing what
// the install left.
var uninstallPermissionGroups = []string{"mongodb-service", "mongodb-remove"}

// uninstallTargets are the uninstall's members, whose uninstall_check facts are read under the member id.
func uninstallTargets(params uninstallParams) []permissionTarget {
	targets := make([]permissionTarget, 0, len(params.Members))
	for _, member := range params.Members {
		targets = append(targets, permissionTarget{NodeID: member.permissionNode(), Subject: member.MemberID, Host: member.Host})
	}
	return targets
}

// unrecordedInstallRule blocks an uninstall on a helper host whose helper has no record of the install, such as one
// made through sudo before the helper was set up.
func unrecordedInstallRule(targets []permissionTarget) BlockingRule {
	return func(ctx CheckContext) RuleResult {
		for _, target := range targets {
			perms := parseAgentPermissions(ctx.SubjectFacts[target.Subject][factAgentPermissions])
			if perms.helperRoute() != "" && perms.Unrecorded {
				return RuleResult{Blocked: true, Reason: reasonPermissionsUnrecorded, Path: target.NodeID}
			}
		}
		return RuleResult{}
	}
}

// permissionNode is the node a member's approval request is kept under, its member id when no node is sealed.
func (m uninstallMember) permissionNode() string {
	if m.NodeID == "" {
		return m.MemberID
	}
	return m.NodeID
}

// uninstallPermissionGate seals the teardown's route and the approval requests its helper hosts wait on.
func uninstallPermissionGate(op *models.OmOperation, subjectFacts map[string]map[string]any, now time.Time) (PermissionOutcome, error) {
	return permissionGate(op, uninstallTargets(uninstallParamsOf(op)), uninstallPermissionGroups, subjectFacts, now)
}

// uninstallElevationRule refuses an uninstall whose members route root work through sudo unless every member
// can become root; members whose helper does the root work need no sudo.
func uninstallElevationRule(params uninstallParams) BlockingRule {
	targets := uninstallTargets(params)
	canElevate := boolFactRule(factCanElevate, uninstallReasonCannotElevate)
	return func(ctx CheckContext) RuleResult {
		routes := targetRoutes(targets, ctx.SubjectFacts)
		viaSudo := slices.ContainsFunc(targets, func(t permissionTarget) bool { return routes[t.NodeID] == runElevationSudo })
		if len(targets) == 0 || viaSudo {
			return canElevate(ctx)
		}
		return RuleResult{}
	}
}

// uninstallPlanActions lists the helper actions a teardown runs on one member's host; the helper removes
// only what its records show it created there.
func uninstallPlanActions(params uninstallParams, nodeID string) []permissionPlanAction {
	actions := []permissionPlanAction{
		{Action: "service.stop", Max: planStepUses, Why: "stop mongod before removing it"},
		{Action: "service.disable", Max: planStepUses, Why: "stop starting mongod at boot"},
		{Action: "remove.config", Max: planStepUses, Why: "remove the mongod.conf the install wrote"},
		{Action: "remove.keyfile", Max: planStepUses, Why: "remove the replica set keyFile"},
		{Action: "remove.packages", Max: planStepUses, Why: "remove the Percona Server for MongoDB packages the install added"},
	}
	for _, member := range params.Members {
		if member.permissionNode() != nodeID {
			continue
		}
		if member.LogPath != "" {
			actions = append(actions, permissionPlanAction{
				Action: "remove.data", Args: map[string]string{"path": path.Dir(member.LogPath)},
				Max: planStepUses, Why: "delete the log directory the install created",
			})
		}
		if member.DataPath != "" {
			actions = append(actions, permissionPlanAction{
				Action: "remove.data", Args: map[string]string{"path": member.DataPath},
				Max: planStepUses, Why: "delete the data directory and its databases",
			})
		}
	}
	return append(actions, permissionPlanAction{Action: "remove.marker", Max: planStepUses, Why: "remove the install marker"})
}
