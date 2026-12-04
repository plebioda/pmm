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
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/common/model"

	omv1 "github.com/percona/pmm/api/om/v1"
	"github.com/percona/pmm/managed/models"
)

// collectPeerMembers maps each replica set to the member_state its monitored members report for
// every member endpoint (member_idx), including members PMM does not monitor itself.
func collectPeerMembers(ctx context.Context, vm victoriaMetricsClient, services []*models.Service, now time.Time) map[string]map[string]string {
	out := map[string]map[string]string{}
	if len(services) == 0 {
		return out
	}

	ids := make([]string, 0, len(services))
	for _, service := range services {
		ids = append(ids, service.ServiceID)
	}

	for batch := range slices.Chunk(ids, queryBatch) {
		matcher := fmt.Sprintf(`service_id=~%q,%s`, strings.Join(batch, "|"), highResolutionJob)
		query := fmt.Sprintf("last_over_time(%s{%s}[%s])", metricPeerMembers, matcher, metricsLookback)
		value, _, _, err := vm.Query(ctx, query, now)
		if err != nil {
			continue
		}
		vector, ok := value.(model.Vector)
		if !ok {
			continue
		}
		for _, sample := range vector {
			rs := string(sample.Metric["rs_nm"])
			endpoint := string(sample.Metric["member_idx"])
			state := string(sample.Metric["member_state"])
			if rs == "" || endpoint == "" {
				continue
			}
			if out[rs] == nil {
				out[rs] = map[string]string{}
			}
			out[rs][endpoint] = state
		}
	}
	return out
}

// addUnmonitoredMembers appends, to each cluster bucket, the members its monitored peers report
// but PMM does not monitor itself: a peer endpoint the bucket does not already cover.
func addUnmonitoredMembers(grouped map[string]map[string][]*omv1.TopologyService, bucketReplSets, bucketEndpoints map[string]map[string]bool, peerMembers map[string]map[string]string) {
	for bucket, replSets := range bucketReplSets {
		env, cluster, _ := strings.Cut(bucket, "\x00")
		for rs := range replSets {
			for endpoint, state := range peerMembers[rs] {
				if bucketEndpoints[bucket][endpoint] {
					continue
				}
				grouped[env][cluster] = append(grouped[env][cluster], unmonitoredMember(rs, endpoint, state))
			}
		}
	}
}

// unmonitoredMember is one replica-set member a monitored peer reports but PMM does not monitor
// itself. Only its endpoint, replica set and state are known; every measured field stays unset.
func unmonitoredMember(replicaSet, endpoint, state string) *omv1.TopologyService {
	role := omv1.ProcessRole_PROCESS_ROLE_MONGOD
	if state == "ARBITER" {
		role = omv1.ProcessRole_PROCESS_ROLE_ARBITER
	}
	name := endpoint
	if host, _, found := strings.Cut(endpoint, ":"); found {
		name = host
	}
	return &omv1.TopologyService{
		ServiceName:            name,
		Host:                   optional(name),
		Endpoint:               optional(endpoint),
		ReplicationSet:         optional(replicaSet),
		State:                  optional(state),
		Status:                 omv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED,
		ProcessRole:            role,
		CpuUsagePercent:        unmeasured,
		ConnectionsFreePercent: unmeasured,
		Unmonitored:            true,
	}
}
