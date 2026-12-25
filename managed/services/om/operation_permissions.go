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
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/reform.v1"

	omv1 "github.com/percona/pmm/api/om/v1"
	"github.com/percona/pmm/managed/models"
)

// factAgentPermissions is the capability fact carrying the host helper's check answer as a JSON string.
const factAgentPermissions = "agent.permissions"

// Run routes PMM Extensions accepts: sudo runs each step as root, the helper routes send root work to the
// host's pmm-operations helper through sudo or its socket.
const (
	runElevationSudo         = "sudo"
	runElevationHelperSudo   = "helper_sudo"
	runElevationHelperSocket = "helper_socket"
)

// permissionsStateReady is the agent.permissions state of a host whose helper is set up and answering.
const permissionsStateReady = "ready"

// Helper grant kinds: one approved plan, and a grant a host admin made with no end.
const (
	grantKindOnce      = "once"
	grantKindPermanent = "permanent"
)

// reasonPermissionsMixedRoutes blocks an operation whose hosts do not all route root work the same way.
const reasonPermissionsMixedRoutes = "permissions_mixed_routes"

// ceilingOff is a group's ceiling on a host whose admin never lets it be granted.
const ceilingOff = "off"

// reasonPermissionsOff blocks an operation that needs a group a host admin has turned off.
const reasonPermissionsOff = "a host admin has turned off permissions this operation needs on a target node; " +
	"see the node on the Permissions page"

// reasonPermissionsPathRoots blocks an install whose folders a host admin has not allowed the helper to create.
const reasonPermissionsPathRoots = "the data or log path is outside the folders a target node allows; " +
	"a host admin can allow one with: sudo pmm-operations paths add <folder>"

// reasonPermissionsUnrecorded blocks an uninstall whose helper would refuse to remove an install it has no record of.
const reasonPermissionsUnrecorded = "the helper on a target node has no record of this install, so it would remove nothing; " +
	"a host admin can record it with: sudo pmm-operations adopt"

// permissionPlanLength is how long a host admin has to approve a plan before PMM asks again with a new code.
const permissionPlanLength = 2 * time.Hour

// Plan action limits: a step's retries, a step that runs twice per operation, and a rollback's retries.
const (
	planStepUses     = 3
	planTwiceUses    = 2 * planStepUses
	planRollbackUses = 2
)

// approvalCodeAlphabet is Crockford base32, the alphabet the helper accepts in an approval code.
const approvalCodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// approvalCodeLength is the number of characters in an approval code, shown as two groups of four.
const approvalCodeLength = 8

// agentPermissions is PMM Extensions' summary of a host helper's check answer.
type agentPermissions struct {
	State     string            `json:"state"`
	Version   string            `json:"version,omitempty"`
	Account   string            `json:"account,omitempty"`
	Elevation string            `json:"elevation,omitempty"`
	Ceilings  map[string]string `json:"ceilings,omitempty"`
	PathRoots []string          `json:"path_roots,omitempty"`
	Granted   []string          `json:"granted,omitempty"`
	// Unrecorded is whether the host holds a PMM install the helper has no record of.
	Unrecorded bool                    `json:"unrecorded,omitempty"`
	Grants     []agentPermissionsGrant `json:"grants,omitempty"`
	Error      string                  `json:"error,omitempty"`
}

// agentPermissionsGrant is one active grant on a host.
type agentPermissionsGrant struct {
	ID          string     `json:"id"`
	Groups      []string   `json:"groups,omitempty"`
	Kind        string     `json:"kind"`
	Ends        *time.Time `json:"ends,omitempty"`
	OperationID string     `json:"operation_id,omitempty"`
}

// permissionRequest is one host's pending approval: the code its plan waits under and the groups it lacks.
type permissionRequest struct {
	Host      string    `json:"host"`
	Code      string    `json:"code"`
	Elevation string    `json:"elevation"`
	Missing   []string  `json:"missing"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
	Sent      bool      `json:"sent,omitempty"`
}

// PermissionOutcome is a permission gate's verdict: Pending parks the operation until a host admin approves,
// Changed writes Params first.
type PermissionOutcome struct {
	Params  []byte
	Changed bool
	Pending bool
	// Since is when the oldest pending request was made.
	Since time.Time
}

// PermissionGateHook decides whether every host allows an operation's root work, from its subjects' facts.
type PermissionGateHook func(op *models.OmOperation, subjectFacts map[string]map[string]any, now time.Time) (PermissionOutcome, error)

// parseAgentPermissions reads the agent.permissions fact, returning an empty summary when it is absent or unreadable.
func parseAgentPermissions(value any) agentPermissions {
	raw, _ := value.(string)
	perms := agentPermissions{}
	if raw == "" {
		return perms
	}
	_ = json.Unmarshal([]byte(raw), &perms)
	return perms
}

// helperRoute returns the run route for a host whose helper is ready, or empty when root work runs through sudo.
func (p agentPermissions) helperRoute() string {
	if p.State != permissionsStateReady {
		return ""
	}
	switch p.Elevation {
	case "sudo":
		return runElevationHelperSudo
	case "socket":
		return runElevationHelperSocket
	default:
		return ""
	}
}

// missingFor lists the groups an operation still needs: none when a once grant was approved for it, else
// the groups no standing grant covers.
func (p agentPermissions) missingFor(operationID string, groups []string) []string {
	for _, g := range p.Grants {
		if g.Kind == grantKindOnce && g.OperationID == operationID {
			return nil
		}
	}
	var missing []string
	for _, group := range groups {
		if !slices.Contains(p.Granted, group) {
			missing = append(missing, group)
		}
	}
	return missing
}

// operationPermissions is the permission state an operation keeps in its params: the run route the gate
// sealed, the approvals it waits on by node, and whether what they granted was dropped.
type operationPermissions struct {
	// Elevation is the run route the permission gate sealed; empty reads as sudo.
	Elevation          string                        `json:"elevation,omitempty"`
	PermissionRequests map[string]*permissionRequest `json:"permission_requests,omitempty"`
	PermissionsDropped bool                          `json:"permissions_dropped,omitempty"`
}

// permissionsOf reads an operation's permission state, empty when its params carry none.
func permissionsOf(op *models.OmOperation) operationPermissions {
	perms := operationPermissions{}
	if len(op.Params) > 0 {
		_ = json.Unmarshal(op.Params, &perms)
	}
	return perms
}

// elevation returns the operation's sealed run route, sudo when none was sealed.
func (p operationPermissions) elevation() string {
	if p.Elevation == "" {
		return runElevationSudo
	}
	return p.Elevation
}

// permissionFields are the params keys operationPermissions writes.
var permissionFields = []string{"elevation", "permission_requests", "permissions_dropped"}

// withPermissions writes an operation's permission state into its params, leaving every other field as it is.
func withPermissions(params []byte, perms operationPermissions) ([]byte, error) {
	fields := map[string]json.RawMessage{}
	if len(params) > 0 {
		err := json.Unmarshal(params, &fields)
		if err != nil {
			return nil, fmt.Errorf("failed to read the operation params: %w", err)
		}
	}
	encoded, err := json.Marshal(perms)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the operation permissions: %w", err)
	}
	written := map[string]json.RawMessage{}
	err = json.Unmarshal(encoded, &written)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the operation permissions: %w", err)
	}
	for _, key := range permissionFields {
		delete(fields, key)
	}
	maps.Copy(fields, written)
	return json.Marshal(fields)
}

// permissionTarget is one host an operation does root work on: the node its request is kept under, the
// check subject its facts are read from, and the executor host the helper runs on.
type permissionTarget struct {
	NodeID  string
	Subject string
	Host    string
}

// targetRoutes returns each target's route by node; a host whose helper is not ready routes through sudo.
func targetRoutes(targets []permissionTarget, subjectFacts map[string]map[string]any) map[string]string {
	routes := make(map[string]string, len(targets))
	for _, target := range targets {
		route := parseAgentPermissions(subjectFacts[target.Subject][factAgentPermissions]).helperRoute()
		if route == "" {
			route = runElevationSudo
		}
		routes[target.NodeID] = route
	}
	return routes
}

// allowsPath reports whether path is, or lies in, one of the folders the host's helper may create under; a host
// that reported no folders is left to the helper's own check.
func (p agentPermissions) allowsPath(path string) bool {
	return len(p.PathRoots) == 0 || slices.ContainsFunc(p.PathRoots, func(root string) bool {
		return path == root || strings.HasPrefix(path, root+"/")
	})
}

// groupsOffRule blocks an operation that needs a group turned off on a helper host, which no approval could grant.
func groupsOffRule(targets []permissionTarget, groups []string) BlockingRule {
	return func(ctx CheckContext) RuleResult {
		for _, target := range targets {
			perms := parseAgentPermissions(ctx.SubjectFacts[target.Subject][factAgentPermissions])
			if perms.helperRoute() == "" {
				continue
			}
			if slices.ContainsFunc(groups, func(group string) bool { return perms.Ceilings[group] == ceilingOff }) {
				return RuleResult{Blocked: true, Reason: reasonPermissionsOff, Path: target.NodeID}
			}
		}
		return RuleResult{}
	}
}

// mixedRoutesRule blocks an operation whose hosts route root work differently, since an operation takes one route.
func mixedRoutesRule(targets []permissionTarget) BlockingRule {
	return func(ctx CheckContext) RuleResult {
		routes := targetRoutes(targets, ctx.SubjectFacts)
		for _, target := range targets {
			if routes[target.NodeID] != routes[targets[0].NodeID] {
				return RuleResult{Blocked: true, Reason: reasonPermissionsMixedRoutes, Path: target.NodeID}
			}
		}
		return RuleResult{}
	}
}

// permissionGate seals an operation's route and, on helper hosts that lack the groups it needs, the approval
// requests it waits on; a request keeps its code until it expires.
func permissionGate(
	op *models.OmOperation, targets []permissionTarget, groups []string, subjectFacts map[string]map[string]any, now time.Time,
) (PermissionOutcome, error) {
	perms := permissionsOf(op)
	routes := targetRoutes(targets, subjectFacts)
	route := runElevationSudo
	if len(targets) > 0 {
		route = routes[targets[0].NodeID]
	}
	requests := maps.Clone(perms.PermissionRequests)
	if requests == nil {
		requests = map[string]*permissionRequest{}
	}
	pending := false
	var since time.Time
	for _, target := range targets {
		if routes[target.NodeID] == runElevationSudo {
			delete(requests, target.NodeID)
			continue
		}
		missing := parseAgentPermissions(subjectFacts[target.Subject][factAgentPermissions]).missingFor(op.ID, groups)
		if len(missing) == 0 {
			continue
		}
		pending = true
		existing := requests[target.NodeID]
		if existing == nil || existing.Elevation != routes[target.NodeID] || !now.Before(existing.Expires) {
			code, err := newApprovalCode()
			if err != nil {
				return PermissionOutcome{}, err
			}
			requests[target.NodeID] = &permissionRequest{
				Host: target.Host, Code: code, Elevation: routes[target.NodeID], Missing: missing,
				Requested: now.UTC(), Expires: now.UTC().Add(permissionPlanLength),
			}
		}
		if since.IsZero() || requests[target.NodeID].Requested.Before(since) {
			since = requests[target.NodeID].Requested
		}
	}
	if len(requests) == 0 {
		requests = nil
	}
	changed := route != perms.elevation() || !maps.EqualFunc(requests, perms.PermissionRequests, samePermissionRequest)
	if !changed {
		return PermissionOutcome{Pending: pending, Since: since}, nil
	}
	perms.Elevation = route
	perms.PermissionRequests = requests
	encoded, err := withPermissions(op.Params, perms)
	if err != nil {
		return PermissionOutcome{}, err
	}
	return PermissionOutcome{Params: encoded, Changed: true, Pending: pending, Since: since}, nil
}

func samePermissionRequest(a, b *permissionRequest) bool {
	return a.Code == b.Code && a.Elevation == b.Elevation
}

// newApprovalCode returns a random XXXX-XXXX code in the helper's alphabet.
func newApprovalCode() (string, error) {
	buf := make([]byte, approvalCodeLength)
	_, err := rand.Read(buf)
	if err != nil {
		return "", fmt.Errorf("failed to generate an approval code: %w", err)
	}
	var b strings.Builder
	for i, c := range buf {
		if i == approvalCodeLength/2 {
			b.WriteByte('-')
		}
		b.WriteByte(approvalCodeAlphabet[int(c)%len(approvalCodeAlphabet)])
	}
	return b.String(), nil
}

// permissionPlan is one host's part of an operation, in the form the helper's approve command reads.
type permissionPlan struct {
	Code          string                 `json:"code"`
	OperationID   string                 `json:"operation_id"`
	OperationKind string                 `json:"operation_kind"`
	Host          string                 `json:"host"`
	Requested     time.Time              `json:"requested"`
	Expires       time.Time              `json:"expires"`
	Actions       []permissionPlanAction `json:"actions"`
}

// permissionPlanAction is one action a plan allows, the values it must have and how often it may run.
type permissionPlanAction struct {
	Action string            `json:"action"`
	Args   map[string]string `json:"args,omitempty"`
	Max    int               `json:"max"`
	Why    string            `json:"why,omitempty"`
}

// newPermissionPlan starts one host's plan for an operation, under the code its request waits on.
func newPermissionPlan(op *models.OmOperation, req *permissionRequest, actions []permissionPlanAction) permissionPlan {
	return permissionPlan{
		Code: req.Code, OperationID: op.ID, OperationKind: op.Kind, Host: req.Host,
		Requested: req.Requested, Expires: req.Expires, Actions: actions,
	}
}

// permissionPlanFor builds the plan one host of an operation is asked to approve.
func permissionPlanFor(op *models.OmOperation, nodeID string, req *permissionRequest) (permissionPlan, error) {
	switch op.Kind {
	case installKind:
		return newPermissionPlan(op, req, installPlanActions(installParamsOf(op))), nil
	case uninstallKind:
		return newPermissionPlan(op, req, uninstallPlanActions(uninstallParamsOf(op), nodeID)), nil
	default:
		return permissionPlan{}, fmt.Errorf("a %s operation has no permission plan", op.Kind)
	}
}

// Permission step kinds om_bootstrap's permission-steps route accepts.
const (
	permissionStepRequest = "request"
	permissionStepDrop    = "drop"
)

// extensionsPermissionStepRequest asks om_bootstrap to leave a plan on a host, or to drop an operation's grant,
// one grant or every grant there.
type extensionsPermissionStepRequest struct {
	Kind             string          `json:"kind"`
	Target           string          `json:"target"`
	Elevation        string          `json:"elevation"`
	OperationID      string          `json:"operation_id,omitempty"`
	GrantID          string          `json:"grant_id,omitempty"`
	DropAll          bool            `json:"drop_all,omitempty"`
	ConfirmPermanent bool            `json:"confirm_permanent,omitempty"`
	Plan             *permissionPlan `json:"plan,omitempty"`
	Codes            []string        `json:"codes,omitempty"`
}

// permissionStepper is the subset of the om_bootstrap client the permission sweep uses, so a test can fake it.
type permissionStepper interface {
	permissionStep(ctx context.Context, req extensionsPermissionStepRequest) (string, error)
}

// permissionStep submits one permission step and returns the submission to observe; the sweep does not await
// it, a plan that never lands is asked for again by a Re-check.
func (c *bootstrapClient) permissionStep(ctx context.Context, req extensionsPermissionStepRequest) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, bootstrapRequestTimeout)
	defer cancel()
	accepted := struct {
		SubmissionID string `json:"submission_id"`
	}{}
	call := inventoryCall{method: http.MethodPost, path: "permission-steps", body: req}
	err := c.app.call(ctx, call, &accepted)
	return accepted.SubmissionID, err
}

// sweepPermissions sends the plans parked operations wait on and drops what ended operations were granted.
func sweepPermissions(ctx context.Context, db *reform.DB, stepper permissionStepper, l *logrus.Entry) {
	ctx = asService(ctx)
	rows, err := db.WithContext(ctx).SelectAllFrom(models.OmOperationTable,
		"WHERE params->'permission_requests' IS NOT NULL AND params->'permissions_dropped' IS NULL "+
			"AND status IN ('awaiting_permissions', 'succeeded', 'cancelled', 'rolled_back', 'abandoned')")
	if err != nil {
		l.WithError(err).Warn("failed to list operations with permission requests")
		return
	}
	for _, row := range rows {
		op := row.(*models.OmOperation) //nolint:forcetypeassert
		err := sweepOperationPermissions(ctx, db, stepper, op)
		if err != nil {
			l.WithField("operation_id", op.ID).WithError(err).Warn("failed to send permission steps")
		}
	}
}

// sweepOperationPermissions sends one operation's unsent plans while it waits, or its drops once it has ended.
func sweepOperationPermissions(ctx context.Context, db *reform.DB, stepper permissionStepper, op *models.OmOperation) error {
	perms := permissionsOf(op)
	ended := op.Status != models.OmOperationAwaitingPermissions
	nodeIDs := slices.Sorted(maps.Keys(perms.PermissionRequests))
	for _, nodeID := range nodeIDs {
		req := perms.PermissionRequests[nodeID]
		step := extensionsPermissionStepRequest{
			Kind: permissionStepRequest, Target: req.Host, Elevation: req.Elevation, OperationID: op.ID,
		}
		switch {
		case ended:
			step.Kind, step.Codes = permissionStepDrop, []string{req.Code}
		case req.Sent:
			continue
		default:
			plan, err := permissionPlanFor(op, nodeID, req)
			if err != nil {
				return err
			}
			step.Plan = &plan
		}
		_, err := stepper.permissionStep(ctx, step)
		if err != nil {
			return err
		}
		req.Sent = true
	}
	perms.PermissionsDropped = ended
	encoded, err := withPermissions(op.Params, perms)
	if err != nil {
		return err
	}
	_, err = db.WithContext(ctx).Exec("UPDATE om_operations SET params = $1 WHERE id = $2 AND version = $3", encoded, op.ID, op.Version)
	if err != nil {
		return fmt.Errorf("failed to record the sent permission steps: %w", err)
	}
	return nil
}

// recheckPermissions asks a parked operation's hosts again: a fresh scan, and every plan sent anew.
func recheckPermissions(ctx context.Context, db *reform.DB, op *models.OmOperation, seenVersion int32) (bool, error) {
	perms := permissionsOf(op)
	for _, req := range perms.PermissionRequests {
		req.Sent = false
	}
	encoded, err := withPermissions(op.Params, perms)
	if err != nil {
		return false, err
	}
	res, err := db.WithContext(ctx).Exec(
		"UPDATE om_operations SET params = $1, rescan_requested_at = now(), version = version + 1 "+
			"WHERE id = $2 AND status = 'awaiting_permissions' AND version = $3",
		encoded, op.ID, seenVersion)
	if err != nil {
		return false, fmt.Errorf("failed to re-check permissions: %w", err)
	}
	moved, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return moved > 0, nil
}

// permissionRequestsToProto lists the approvals a parked operation waits on, in node order.
func permissionRequestsToProto(op *models.OmOperation) []*omv1.PermissionRequest {
	if op.Status != models.OmOperationAwaitingPermissions {
		return nil
	}
	perms := permissionsOf(op)
	out := make([]*omv1.PermissionRequest, 0, len(perms.PermissionRequests))
	for _, nodeID := range slices.Sorted(maps.Keys(perms.PermissionRequests)) {
		req := perms.PermissionRequests[nodeID]
		out = append(out, &omv1.PermissionRequest{
			NodeId: nodeID, Host: req.Host, Code: req.Code, MissingGroups: req.Missing,
			ExpiresAt: timestamppb.New(req.Expires),
		})
	}
	return out
}
