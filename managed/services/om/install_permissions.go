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
	"strings"
	"time"

	"github.com/percona/pmm/managed/models"
)

// installPermissionGroups are the helper groups an install's forward steps need; rollback removes only what
// the operation created, which the helper allows under the same grant.
var installPermissionGroups = []string{"mongodb-packages", "mongodb-config", "mongodb-service"}

// installTargets are the install's nodes, whose install_check facts are read under the node id.
func installTargets(params installParams) []permissionTarget {
	targets := make([]permissionTarget, 0, len(params.NodeIDs))
	for _, nodeID := range params.NodeIDs {
		targets = append(targets, permissionTarget{NodeID: nodeID, Subject: nodeID, Host: params.Hosts[nodeID]})
	}
	return targets
}

// installRoutes returns each node's route; a node whose helper is not ready routes through sudo.
func installRoutes(params installParams, subjectFacts map[string]map[string]any) map[string]string {
	return targetRoutes(installTargets(params), subjectFacts)
}

// installPermissionsRule blocks an install whose nodes route root work differently, since one bootstrap run
// takes one route.
func installPermissionsRule(params installParams) BlockingRule {
	return mixedRoutesRule(installTargets(params))
}

// installPathRootsRule blocks an install whose data or log folder a target node's helper would refuse to create.
func installPathRootsRule(params installParams) BlockingRule {
	return func(ctx CheckContext) RuleResult {
		for _, nodeID := range params.NodeIDs {
			perms := parseAgentPermissions(ctx.SubjectFacts[nodeID][factAgentPermissions])
			if perms.helperRoute() == "" || (perms.allowsPath(params.DataPath) && perms.allowsPath(path.Dir(params.LogPath))) {
				continue
			}
			return RuleResult{Blocked: true, Reason: reasonPermissionsPathRoots, Path: nodeID}
		}
		return RuleResult{}
	}
}

// installPermissionGate seals the install's route and the approval requests its helper hosts wait on.
func installPermissionGate(op *models.OmOperation, subjectFacts map[string]map[string]any, now time.Time) (PermissionOutcome, error) {
	return permissionGate(op, installTargets(installParamsOf(op)), installPermissionGroups, subjectFacts, now)
}

// installPlanActions lists the helper actions an install runs on one host, with room for its retries;
// values PMM Extensions works out during the run, such as file digests, stay open.
func installPlanActions(params installParams) []permissionPlanAction {
	return []permissionPlanAction{
		{
			Action: "packages.release_line", Args: map[string]string{"line": psmdbChannel(params.MongoDBVersion)},
			Max: planStepUses, Why: "enable the Percona Server for MongoDB repository",
		},
		{Action: "marker.set", Max: planStepUses, Why: "mark the host as installed by this operation"},
		{Action: "packages.install", Max: planStepUses, Why: "install Percona Server for MongoDB"},
		{Action: "keyfile.write", Max: planStepUses, Why: "write the replica set keyFile"},
		{Action: "dirs.create", Args: map[string]string{"path": params.DataPath}, Max: planStepUses, Why: "create the data directory"},
		{Action: "dirs.create", Args: map[string]string{"path": path.Dir(params.LogPath)}, Max: planStepUses, Why: "create the log directory"},
		{Action: "config.write", Max: planTwiceUses, Why: "write mongod.conf, then again with authorization on"},
		{Action: "service.enable", Max: planStepUses, Why: "start mongod at boot"},
		{Action: "service.restart", Max: planTwiceUses, Why: "start mongod, then restart it with authorization on"},
		{Action: "service.stop", Max: planRollbackUses, Why: "stop mongod if the install rolls back"},
		{Action: "service.disable", Max: planRollbackUses, Why: "stop starting mongod at boot if the install rolls back"},
	}
}

// psmdbChannel turns a MongoDB version such as 8.0 or 8.0.4 into its repository channel, psmdb-80.
func psmdbChannel(version string) string {
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	return "psmdb-" + major + minor
}
