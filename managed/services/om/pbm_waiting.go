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
	"fmt"
	"slices"
	"time"

	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// pbmWaitingReadWait bounds how long a read of an operation takes to find out what the operation waits for.
const pbmWaitingReadWait = 3 * time.Second

// pbmWaitingOf returns the code and the text of what an unfinished backup-agent operation or release waits for: the members its
// check has not read, or the backup agents that keep a configure's refresh from settling; both are empty when there is nothing to say.
func pbmWaitingOf(ctx context.Context, q *reform.Querier, reader factObservationReader, op *models.OmOperation, now time.Time) (string, string, error) {
	switch {
	case op.Status == models.OmOperationChecking && op.Kind == releaseKind && reader != nil:
		return releaseWaitingOf(ctx, reader, op, now)
	case op.Status == models.OmOperationChecking && slices.Contains(pbmAgentKinds, op.Kind) && reader != nil:
		hosts, err := pbmCheckUnread(ctx, reader, op, now)
		if err != nil || len(hosts) == 0 {
			return "", "", err
		}
		return pbmReasonMembersUnread, fmt.Sprintf("PMM has not read the members on %s yet; check that their pmm-agents are connected",
			pbmNamedHosts(hosts)), nil
	case op.Status == models.OmOperationRunning && op.Kind == pbmConfigureKind:
		nodes, err := pbmRefreshWaitsFor(q, op, now)
		if err != nil || len(nodes) == 0 {
			return "", "", err
		}
		return pbmReasonAgentsNotOk, pbmAgentsNotOkText(nodes), nil
	}
	return "", "", nil
}

// pbmRefreshWaitsFor returns the nodes whose backup agents were not ok in the last read of a configure's refresh, once the
// refresh has waited longer than an agent takes to come back after a restart.
func pbmRefreshWaitsFor(q *reform.Querier, op *models.OmOperation, now time.Time) ([]string, error) {
	stepStatus, ref, err := pbmLatestRefresh(q, op)
	if err != nil {
		return nil, err
	}
	ended := stepStatus == models.OmStepSucceeded || stepStatus == models.OmStepFailed
	if ended || ref.RequestedAt == nil || now.Sub(*ref.RequestedAt) < pbmStorageCheckWait {
		return nil, nil
	}
	return ref.Nodes, nil
}

// pbmNotOkNodes returns the nodes a configure's unfinished refresh step was waiting for, by the step's result.
func pbmNotOkNodes(op *models.OmOperation, result []byte) []string {
	var ref pbmStepRef
	if op.Kind != pbmConfigureKind || len(result) == 0 || json.Unmarshal(result, &ref) != nil || ref.Reason != "" {
		return nil
	}
	return ref.Nodes
}

// pbmAgentsNotOkText names the nodes whose backup agents PBM reports as not ok and says what to do about them.
func pbmAgentsNotOkText(nodes []string) string {
	return fmt.Sprintf("PBM reports that pbm-agent is not ok on %s; start it there or, if a host is gone for good, "+
		"remove that host from the replica set", pbmNamedHosts(nodes))
}
