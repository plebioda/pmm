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
	"cmp"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/AlekSi/pointer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	omv1 "github.com/percona/pmm/api/om/v1"
)

// How often a drop asks om_inventory to record it, how long it waits (under the proxy's 60 s read
// timeout), and how long the rescan of a drop still running may take to start.
const (
	dropPollInterval = time.Second
	dropWaitLimit    = 20 * time.Second
	dropRefreshLimit = 10 * time.Second
)

// Statuses om_inventory reports for a drop it records from its step's output.
const (
	permissionDropOk       = "ok"
	permissionDropInFlight = "in_flight"
)

// permissionDropResult is om_inventory's answer to recording a drop on its host.
type permissionDropResult struct {
	Status string  `json:"status"`
	Detail *string `json:"detail"`
}

// DropHostPermissions drops one grant, or every grant, on a host through its helper.
func (s *Service) DropHostPermissions(ctx context.Context, req *omv1.DropHostPermissionsRequest) (*omv1.DropHostPermissionsResponse, error) {
	if (req.GetGrantId() != "") == req.GetAll() {
		return nil, status.Error(codes.InvalidArgument, "set exactly one of grant_id and all")
	}
	if s.bootstrap == nil {
		return nil, status.Error(codes.FailedPrecondition, extensionsNotConfigured)
	}
	probe, err := s.inventoryProbe()
	if err != nil {
		return nil, err
	}
	host := extensionsHost{}
	err = probe.call(ctx, inventoryCall{method: http.MethodGet, path: inventoryPath("hosts", req.GetNodeId())}, &host)
	if err != nil {
		return nil, err
	}
	step, err := hostDropStep(host, req)
	if err != nil {
		return nil, err
	}
	submissionID, err := s.bootstrap.permissionStep(ctx, step)
	if err != nil {
		return nil, err
	}
	done, err := s.awaitPermissionDrop(ctx, probe, req.GetNodeId(), submissionID)
	if err != nil {
		return nil, err
	}
	resp := &omv1.DropHostPermissionsResponse{Done: done}
	if done {
		return resp, nil
	}
	// The caller may have hung up by now; the host still needs its rescan.
	refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dropRefreshLimit)
	defer cancel()
	refresh, err := s.TriggerInventoryRefresh(refreshCtx, &omv1.TriggerInventoryRefreshRequest{NodeIds: []string{req.GetNodeId()}})
	if err != nil {
		s.l.WithError(err).WithField("node_id", req.GetNodeId()).Warn("failed to refresh a host after dropping its permissions")
		return resp, nil
	}
	resp.RefreshRunId = refresh.GetRunId()
	return resp, nil
}

// hostDropStep builds the drop for a host whose helper is ready, refusing a grant the host does not report
// and a permanent grant the request does not confirm.
func hostDropStep(host extensionsHost, req *omv1.DropHostPermissionsRequest) (extensionsPermissionStepRequest, error) {
	perms := parseAgentPermissions(host.Observed[factAgentPermissions])
	route := perms.helperRoute()
	if route == "" || host.ExecutorHost == nil {
		return extensionsPermissionStepRequest{}, status.Error(codes.FailedPrecondition,
			"the host's pmm-operations helper is not set up, so it holds no grant PMM can drop")
	}
	step := extensionsPermissionStepRequest{
		Kind: permissionStepDrop, Target: *host.ExecutorHost, Elevation: route, DropAll: req.GetAll(),
		ConfirmPermanent: req.GetConfirmPermanent(),
	}
	selected := perms.Grants
	if req.GetGrantId() != "" {
		i := slices.IndexFunc(perms.Grants, func(g agentPermissionsGrant) bool { return g.ID == req.GetGrantId() })
		if i < 0 {
			return extensionsPermissionStepRequest{}, status.Errorf(codes.NotFound, "the host reports no grant %s", req.GetGrantId())
		}
		step.GrantID, selected = req.GetGrantId(), perms.Grants[i:i+1]
	}
	if !req.GetConfirmPermanent() {
		for _, g := range selected {
			if g.Kind == grantKindPermanent {
				return extensionsPermissionStepRequest{}, status.Errorf(codes.FailedPrecondition,
					"grant %s is permanent: a host admin made it on the host, so the drop must set confirm_permanent", g.ID)
			}
		}
	}
	return step, nil
}

// awaitPermissionDrop asks om_inventory to record a drop until it has, reporting false when the wait ran out first.
func (s *Service) awaitPermissionDrop(ctx context.Context, probe extensionsApp, nodeID, submissionID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(s.dropWait, dropWaitLimit))
	defer cancel()
	ticker := time.NewTicker(cmp.Or(s.dropPoll, dropPollInterval))
	defer ticker.Stop()
	call := inventoryCall{method: http.MethodPost, path: inventoryPath("hosts", nodeID, "permission-drops", submissionID)}
	for {
		result := permissionDropResult{}
		err := probe.call(ctx, call, &result)
		switch {
		case err != nil && ctx.Err() == nil:
			return false, err
		case err != nil:
		case result.Status == permissionDropOk:
			return true, nil
		case result.Status != permissionDropInFlight:
			return false, status.Errorf(codes.FailedPrecondition, "the host's helper did not drop the grants: %s",
				pointer.GetString(result.Detail))
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-ticker.C:
		}
	}
}
