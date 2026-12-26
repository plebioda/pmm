// Copyright (C) 2023 Percona LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package operations

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (h *testHost) host(path string) string { return filepath.Join(h.e.Paths.Root, path) }

func (h *testHost) records() *Records {
	rec, err := LoadRecords(h.e.Paths)
	require.NoError(h.t, err)
	return rec
}

func (h *testHost) check() *CheckResult {
	resp := h.e.Handle(h.t.Context(), Envelope{Verb: VerbCheck}, h.agent())
	require.True(h.t, resp.OK, resp.Error)
	return resp.Check
}

func TestCreateDirTakesOverAnEmptyPackageFolder(t *testing.T) {
	for name, tc := range map[string]struct {
		packagesOperation string
		file              bool
		recorded          bool
	}{
		"empty, packages from this operation":     {packagesOperation: "op-1", recorded: true},
		"packages from another operation":         {packagesOperation: "op-0"},
		"packages were there before the helper":   {},
		"the folder already holds someone's data": {packagesOperation: "op-1", file: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newTestHost(t)
			h.grant(KindFor, time.Hour, GroupConfig)
			dir := h.host("/var/lib/mongo")
			require.NoError(t, os.Mkdir(dir, 0o755))
			if tc.file {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "WiredTiger"), nil, 0o600))
			}
			rec := h.records()
			rec.PackagesOperation = tc.packagesOperation
			require.NoError(t, SaveRecords(h.e.Paths, rec))

			resp := h.run(GroupConfig, Request{Action: "dirs.create", OperationID: "op-1", Args: map[string]string{"path": "/var/lib/mongo"}})
			require.True(t, resp.OK, resp.Error)
			assert.Equal(t, tc.recorded, len(h.records().Dirs) == 1)
		})
	}
}

func TestRemoveDataOfAMissingFolder(t *testing.T) {
	h := newTestHost(t)
	h.policy.Longest[GroupRemove] = "1h"
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	h.grant(KindFor, time.Hour, GroupRemove)
	remove := func(path string) Response {
		return h.run(GroupRemove, Request{Action: "remove.data", Args: map[string]string{"path": path}})
	}
	resp := remove("/var/lib/mongo")
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, "nothing", resp.Receipt.Values["removed"])
	assert.True(t, remove("/srv/absent").Refused, "the helper does not say what exists outside the path roots")
}

func TestHistoryCountsAKeptFolderApart(t *testing.T) {
	h := newTestHost(t)
	h.policy.Longest[GroupRemove] = "1h"
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	h.grant(KindFor, time.Hour, GroupRemove)
	require.NoError(t, os.MkdirAll(h.host("/var/log/mongodb"), 0o750))
	require.NoError(t, os.WriteFile(h.e.Paths.MongodConfig, []byte(freshConfig), 0o600))

	resp := h.run(GroupRemove, Request{Action: "remove.data", Args: map[string]string{"path": "/var/log/mongodb"}})
	assert.True(t, resp.Refused, "the caller still learns that nothing was removed")
	assert.Equal(t, "/var/log/mongodb was not created by the helper, so it is left alone", resp.Error)
	assert.DirExists(t, h.host("/var/log/mongodb"))
	history := h.check().History
	require.NotEmpty(t, history)
	assert.Equal(t, []int{1, 0, 1}, []int{history[0].Count, history[0].Failed, history[0].Kept})

	assert.True(t, h.run(GroupRemove, Request{Action: "remove.config"}).Refused)
	history = h.check().History
	assert.Equal(t, []int{2, 1, 1}, []int{history[0].Count, history[0].Failed, history[0].Kept})
}

func TestAdoptHandsOverASudoInstall(t *testing.T) {
	h := newTestHost(t)
	h.policy.Longest[GroupRemove] = "1h"
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	h.grant(KindFor, time.Hour, GroupRemove)
	assert.False(t, h.check().Unrecorded, "nothing is installed")
	_, err := h.e.FindAdoption(t.Context(), h.policy, h.records())
	require.ErrorContains(t, err, "no Operations install marker")

	config := strings.Replace(freshConfig, "/var/log/mongodb/mongod.log", "/srv/log/mongod.log", 1)
	require.NoError(t, os.WriteFile(h.e.Paths.MongodConfig, []byte(config), 0o600))
	require.NoError(t, os.WriteFile(h.e.Paths.Marker, []byte("run-1\n"), 0o600))
	require.NoError(t, os.MkdirAll(h.host("/var/lib/mongo/journal"), 0o750))
	assert.True(t, h.check().Unrecorded)
	assert.True(t, h.run(GroupRemove, Request{Action: "remove.config"}).Refused, "not the helper's before a host admin hands it over")

	rec := h.records()
	a, err := h.e.FindAdoption(t.Context(), h.policy, rec)
	require.NoError(t, err)
	assert.Equal(t, "run-1", a.RunID)
	assert.Equal(t, []string{h.e.Paths.MongodConfig, h.e.Paths.Marker}, a.Files)
	require.Len(t, a.Dirs, 1)
	assert.Equal(t, "/var/lib/mongo", a.Dirs[0].Path)
	assert.Equal(t, []string{"/srv/log is outside the path roots; add one first: pmm-operations paths add <root>"}, a.Skipped)
	a.Apply(rec, h.now)
	require.NoError(t, SaveRecords(h.e.Paths, rec))

	assert.False(t, h.check().Unrecorded)
	_, err = h.e.FindAdoption(t.Context(), h.policy, h.records())
	require.EqualError(t, err, "the helper already has this install in its records")
	for _, req := range []Request{
		{Action: "remove.config"},
		{Action: "remove.data", Args: map[string]string{"path": "/var/lib/mongo"}},
		{Action: "remove.marker"},
	} {
		resp := h.run(GroupRemove, req)
		require.True(t, resp.OK, "%s: %s", req.Action, resp.Error)
	}
	assert.NoFileExists(t, h.e.Paths.MongodConfig)
	assert.NoDirExists(t, h.host("/var/lib/mongo"))
}

func TestAdoptLeavesALinkedDataFolder(t *testing.T) {
	h := newTestHost(t)
	require.NoError(t, os.WriteFile(h.e.Paths.MongodConfig, []byte("storage:\n  dbPath: /var/lib/mongo\n"), 0o600))
	require.NoError(t, os.WriteFile(h.e.Paths.Marker, []byte("run-1\n"), 0o600))
	require.NoError(t, os.Symlink(t.TempDir(), h.host("/var/lib/mongo")))
	a, err := h.e.FindAdoption(t.Context(), h.policy, h.records())
	require.NoError(t, err)
	assert.Empty(t, a.Dirs)
	require.Len(t, a.Skipped, 1)
	assert.Contains(t, a.Skipped[0], "/var/lib/mongo")
}

func TestHistoryFoldsUsesAndRefusals(t *testing.T) {
	h := newTestHost(t)
	at := func(minute int) time.Time { return h.now.Add(time.Duration(minute) * time.Minute) }
	for _, r := range []AuditRecord{
		{Time: at(0), Event: "approve", Caller: "root (sudo from ann)", GrantID: "g1", OperationID: "op-1", Result: "ok", Values: map[string]string{"code": "7Q4M-2KXD"}},
		{Time: at(1), Event: "start", Caller: "pmm-agent", GrantID: "g1", OperationID: "op-1", Action: "service.stop", Result: "pending"},
		{Time: at(1), Event: "done", Caller: "pmm-agent", GrantID: "g1", OperationID: "op-1", Action: "service.stop", Result: "ok"},
		{Time: at(2), Event: "done", Caller: "pmm-agent", GrantID: "own-rollback:g1", OperationID: "op-1", Action: "remove.config", Result: "refused"},
		{Time: at(2), Event: "done", Caller: "pmm-agent", GrantID: "g1", OperationID: "op-1", Action: "remove.data", Result: "kept"},
		{Time: at(3), Event: "refused", Caller: "pmm-agent", Action: "service.start", Result: "refused", Detail: "no grant"},
		{Time: at(4), Event: "refused", Caller: "pmm-agent", Action: "service.start", Result: "refused", Detail: "no grant"},
		{Time: at(5), Event: "drop", Caller: "pmm-agent", PMMUser: "admin", GrantID: "g1", OperationID: "op-1", Result: "ok"},
	} {
		require.NoError(t, Audit(h.e.Paths, r))
	}
	got, err := History(h.e.Paths)
	require.NoError(t, err)
	assert.Equal(t, []HistoryEntry{
		{Time: at(5), Event: "drop", By: "admin", GrantID: "g1", OperationID: "op-1"},
		{Time: at(4), Event: "refused", By: "pmm-agent", Action: "service.start", Detail: "no grant", Count: 2},
		{Time: at(2), Event: "use", By: "pmm-agent", GrantID: "g1", OperationID: "op-1", Count: 3, Failed: 1, Kept: 1},
		{Time: at(0), Event: "approve", By: "root (sudo from ann)", GrantID: "g1", OperationID: "op-1", Detail: "code=7Q4M-2KXD"},
	}, got)
	assert.Equal(t, got, h.check().History)
}

func TestHistoryIsBounded(t *testing.T) {
	h := newTestHost(t)
	line, err := json.Marshal(AuditRecord{Time: h.now, Event: "grant", Caller: "root", Detail: strings.Repeat("x", 1000)})
	require.NoError(t, err)
	content := strings.Repeat(string(line)+"\n", 400) + "not json\n"
	require.NoError(t, os.WriteFile(h.e.Paths.Audit, []byte(content), 0o600))
	got, err := History(h.e.Paths)
	require.NoError(t, err)
	assert.Len(t, got, historyLength)
}
