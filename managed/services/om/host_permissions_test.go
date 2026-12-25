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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	omv1 "github.com/percona/pmm/api/om/v1"
)

const droppableGrant = "a1f5f578533d4005"

// helperHost is a host whose helper is ready through sudo and holds one standing grant.
var helperHost = `{"node_id": "n1", "executor_host": "node02", "observed": {"agent.permissions": ` +
	`"{\"state\":\"ready\",\"elevation\":\"sudo\",\"granted\":[\"mongodb-service\"],` +
	`\"grants\":[{\"id\":\"` + droppableGrant + `\",\"groups\":[\"mongodb-service\"],\"kind\":\"for\"}]}"}}`

const permanentGrant = "9e0c1d2b3a4f5e6d"

// permanentHost is helperHost with a permanent grant a host admin made beside the standing one.
var permanentHost = `{"node_id": "n1", "executor_host": "node02", "observed": {"agent.permissions": ` +
	`"{\"state\":\"ready\",\"elevation\":\"sudo\",\"granted\":[\"mongodb-service\"],\"grants\":[` +
	`{\"id\":\"` + droppableGrant + `\",\"groups\":[\"mongodb-service\"],\"kind\":\"for\"},` +
	`{\"id\":\"` + permanentGrant + `\",\"groups\":[\"mongodb-service\"],\"kind\":\"permanent\"}]}"}}`

// quickDrops shortens a service's drop polling and waits at most wait.
func quickDrops(svc *Service, wait time.Duration) *Service {
	svc.dropPoll, svc.dropWait = time.Millisecond, wait
	return svc
}

func TestDropHostPermissions(t *testing.T) {
	t.Parallel()

	t.Run("drops one grant as the caller and waits until the host's permissions are recorded", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost, `{"submission_id": "42"}`,
			`{"status": "in_flight"}`, `{"status": "ok", "permissions": "{\"state\":\"ready\"}"}`)

		resp, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t),
			&omv1.DropHostPermissionsRequest{NodeId: "n1", GrantId: droppableGrant})

		require.NoError(t, err)
		assert.True(t, resp.GetDone())
		assert.Empty(t, resp.GetRefreshRunId(), "a recorded drop needs no rescan")
		require.Len(t, stub.calls, 4)
		drop := stub.calls[1]
		assert.True(t, strings.HasSuffix(drop.path, "/permission-steps"), drop.path)
		assert.JSONEq(t, `{"kind": "drop", "target": "node02", "elevation": "helper_sudo", "grant_id": "`+droppableGrant+`"}`, drop.body)
		assert.Equal(t, "Bearer glsa_caller", drop.authorization, "the caller's own role decides whether it may drop")
		record := stub.calls[3]
		assert.Equal(t, http.MethodPost, record.method)
		assert.True(t, strings.HasSuffix(record.path, "/hosts/n1/permission-drops/42"), record.path)
		assert.Equal(t, "Bearer glsa_caller", record.authorization)
	})

	t.Run("drops every grant", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost, `{"submission_id": "43"}`, `{"status": "ok"}`)

		resp, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t), &omv1.DropHostPermissionsRequest{NodeId: "n1", All: true})

		require.NoError(t, err)
		assert.True(t, resp.GetDone())
		assert.JSONEq(t, `{"kind": "drop", "target": "node02", "elevation": "helper_sudo", "drop_all": true}`, stub.calls[1].body)
		assert.Len(t, stub.calls, 3)
	})

	t.Run("a failed drop says why and refreshes nothing", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost, `{"submission_id": "44"}`,
			`{"status": "failed", "detail": "the helper refused the caller"}`)

		_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t), &omv1.DropHostPermissionsRequest{NodeId: "n1", All: true})

		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.Equal(t, "the host's helper did not drop the grants: the helper refused the caller", status.Convert(err).Message())
		assert.Len(t, stub.calls, 3)
	})

	t.Run("a grant the host does not report is not dropped", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost)

		_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t),
			&omv1.DropHostPermissionsRequest{NodeId: "n1", GrantId: "0000000000000000"})

		assert.Equal(t, codes.NotFound, status.Code(err))
		assert.Len(t, stub.calls, 1)
	})

	t.Run("a host without a ready helper has nothing to drop", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, `{"node_id": "n1", "executor_host": "node02", "observed": {}}`)

		_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t), &omv1.DropHostPermissionsRequest{NodeId: "n1", All: true})

		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.Len(t, stub.calls, 1)
	})

	t.Run("a drop names one grant or all", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost)
		for _, req := range []*omv1.DropHostPermissionsRequest{
			{NodeId: "n1"}, {NodeId: "n1", GrantId: droppableGrant, All: true},
		} {
			_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t), req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
		}
		assert.Empty(t, stub.calls)
	})
}

func TestDropHostPermissionsPermanent(t *testing.T) {
	t.Parallel()

	t.Run("a drop that takes a permanent grant is refused unless the request confirms it", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, permanentHost)
		for _, req := range []*omv1.DropHostPermissionsRequest{
			{NodeId: "n1", GrantId: permanentGrant}, {NodeId: "n1", All: true},
		} {
			_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t), req)
			require.Error(t, err)
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), permanentGrant)
		}
		assert.Len(t, stub.calls, 2, "only the host is read; nothing reaches it")
	})

	t.Run("a confirmed drop of a permanent grant tells the helper", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, permanentHost, `{"submission_id": "47"}`, `{"status": "ok"}`)

		resp, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t),
			&omv1.DropHostPermissionsRequest{NodeId: "n1", All: true, ConfirmPermanent: true})

		require.NoError(t, err)
		assert.True(t, resp.GetDone())
		assert.JSONEq(t, `{"kind": "drop", "target": "node02", "elevation": "helper_sudo", "drop_all": true, "confirm_permanent": true}`,
			stub.calls[1].body)
	})

	t.Run("a grant that is not permanent needs no confirming on a host that holds one", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, permanentHost, `{"submission_id": "48"}`, `{"status": "ok"}`)

		_, err := quickDrops(stub.service(t), time.Minute).DropHostPermissions(callerContext(t),
			&omv1.DropHostPermissionsRequest{NodeId: "n1", GrantId: droppableGrant})

		require.NoError(t, err)
		assert.JSONEq(t, `{"kind": "drop", "target": "node02", "elevation": "helper_sudo", "grant_id": "`+droppableGrant+`"}`, stub.calls[1].body)
	})
}

func TestDropHostPermissionsStillRunning(t *testing.T) {
	t.Parallel()

	t.Run("a drop still running when the wait ends is not done, and the host is rescanned", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost, `{"submission_id": "45"}`, `{"status": "in_flight"}`)

		resp, err := quickDrops(stub.service(t), 20*time.Millisecond).DropHostPermissions(callerContext(t),
			&omv1.DropHostPermissionsRequest{NodeId: "n1", All: true})

		require.NoError(t, err)
		assert.False(t, resp.GetDone())
		assert.True(t, strings.HasSuffix(stub.calls[len(stub.calls)-1].path, "/runs"), "the host is refreshed anyway")
	})

	t.Run("a caller that hangs up while it waits still gets the host rescanned", func(t *testing.T) {
		t.Parallel()
		stub := newSEPStubSeq(t, http.StatusOK, helperHost, `{"submission_id": "46"}`, `{"status": "in_flight"}`)
		ctx, cancel := context.WithCancel(callerContext(t))
		time.AfterFunc(20*time.Millisecond, cancel)

		_, _ = quickDrops(stub.service(t), time.Minute).DropHostPermissions(ctx,
			&omv1.DropHostPermissionsRequest{NodeId: "n1", All: true})

		last := stub.calls[len(stub.calls)-1]
		assert.True(t, strings.HasSuffix(last.path, "/runs"), last.path)
		assert.Equal(t, "Bearer glsa_caller", last.authorization)
	})
}
