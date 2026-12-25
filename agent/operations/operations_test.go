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
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRunner struct {
	calls    []string
	isActive string
}

func (f *fakeRunner) Run(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "runuser":
		data, err := os.ReadFile(args[len(args)-2])
		return string(data) + "outputConfig: true\n", err
	case name == "systemctl" && args[0] == "is-active":
		return f.isActive + "\n", nil
	case name == "systemctl" && args[0] == "show":
		return "{ path=/usr/bin/mongod ; argv[]=/usr/bin/mongod -f /etc/mongod.conf }", nil
	}
	return "", nil
}

type testHost struct {
	t      testing.TB
	e      *Engine
	runner *fakeRunner
	policy *Policy
	now    time.Time
}

func newTestHost(tb testing.TB) *testHost {
	tb.Helper()
	root := tb.TempDir()
	paths := NewPaths(root)
	paths.RootUID = os.Getuid()
	paths.RootGID = os.Getgid()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	p := DefaultPolicy("pmm-agent", os.Getuid(), os.Getgid(), ElevationSudo, now)
	for _, d := range []string{"/etc", "/var/lib", "/var/log", "/run", "/usr/libexec"} {
		require.NoError(tb, os.MkdirAll(filepath.Join(root, d), 0o755))
	}
	require.NoError(tb, PrepareLayout(paths, &p))
	require.NoError(tb, SavePolicy(paths, &p))
	runner := &fakeRunner{isActive: "inactive"}
	e := &Engine{
		Paths:      paths,
		Now:        func() time.Time { return now },
		Runner:     runner,
		LookupUser: func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil },
	}
	return &testHost{t: tb, e: e, runner: runner, policy: &p, now: now}
}

func (h *testHost) agent() Caller { return Caller{UID: h.policy.UID, Frontend: FrontendSudo} }

func (h *testHost) run(group Group, req Request) Response {
	data, err := json.Marshal(req)
	require.NoError(h.t, err)
	return h.e.Handle(h.t.Context(), Envelope{Verb: VerbRun, Group: group, Request: data}, h.agent())
}

func (h *testHost) grant(kind GrantKind, length time.Duration, groups ...Group) *Grant {
	g, err := NewStandingGrant(h.policy, groups, kind, length, time.Time{}, h.now, "root")
	require.NoError(h.t, err)
	require.NoError(h.t, SaveGrant(h.e.Paths, g))
	return g
}

func (h *testHost) payload(content string) string {
	sum := sha256Hex([]byte(content))
	require.NoError(h.t, os.WriteFile(filepath.Join(h.e.Paths.Payloads, sum), []byte(content), 0o600))
	return sum
}

const freshConfig = "net:\n  bindIp: 127.0.0.1,10.0.0.5\n  port: 27017\nstorage:\n  dbPath: /var/lib/mongo\n" +
	"replication:\n  replSetName: rs0\nprocessManagement:\n  fork: true\n  pidFilePath: /var/run/mongod.pid\n" +
	"systemLog:\n  destination: file\n  path: /var/log/mongodb/mongod.log\n  logAppend: true\n"

func TestDecodeStrict(t *testing.T) {
	var r Request
	require.NoError(t, DecodeStrict([]byte(`{"action":"service.start"}`), &r))
	require.ErrorContains(t, DecodeStrict([]byte(`{"action":"a","action":"b"}`), &r), "duplicate key action")
	require.ErrorContains(t, DecodeStrict([]byte(`{"action":"a","command":"sh"}`), &r), "unknown field")
	assert.ErrorContains(t, DecodeStrict([]byte(`{"action":"a"} {}`), &r), "data after the value")
}

func TestSanitize(t *testing.T) {
	assert.Equal(t, "evil.conf", Sanitize("evil\u202e.conf\u200b"))
	assert.Equal(t, "a b", Sanitize("a\x1b b"))
}

func TestCallerChecks(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupService)
	data, err := json.Marshal(Request{Action: "service.restart"})
	require.NoError(t, err)
	resp := h.e.Handle(t.Context(), Envelope{Verb: VerbRun, Group: GroupService, Request: data}, Caller{UID: h.policy.UID + 1, Frontend: FrontendSudo})
	assert.True(t, resp.Refused)
	assert.Contains(t, resp.Error, "is not the service account")
	resp = h.e.Handle(t.Context(), Envelope{Verb: VerbRun, Group: GroupService, Request: data}, Caller{UID: h.policy.UID, Frontend: FrontendSocket})
	assert.True(t, resp.Refused)
	assert.Contains(t, resp.Error, "only through sudo")
	assert.True(t, h.run(GroupService, Request{Action: "service.restart"}).OK)
}

func TestStandingGrants(t *testing.T) {
	h := newTestHost(t)
	resp := h.run(GroupService, Request{Action: "service.restart"})
	assert.True(t, resp.Refused)
	assert.Contains(t, resp.Error, "no grant on this host allows service.restart")

	h.grant(KindFor, time.Hour, GroupService)
	resp = h.run(GroupService, Request{Action: "service.restart"})
	require.True(t, resp.OK, resp.Error)
	assert.Contains(t, h.runner.calls, "systemctl restart mongod.service")

	resp = h.run(GroupConfig, Request{Action: "service.restart"})
	assert.Contains(t, resp.Error, "belongs to mongodb-service, not mongodb-config")

	h.e.Now = func() time.Time { return h.now.Add(2 * time.Hour) }
	resp = h.run(GroupService, Request{Action: "service.restart"})
	assert.True(t, resp.Refused, "an expired grant allows nothing")
}

func TestCeilingAndLongestApplyToExistingGrants(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, 48*time.Hour, GroupService)
	require.True(t, h.run(GroupService, Request{Action: "service.start"}).OK)

	h.policy.Ceilings[GroupService] = CeilingOff
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	resp := h.run(GroupService, Request{Action: "service.start"})
	assert.Contains(t, resp.Error, "mongodb-service is off on this host")

	h.policy.Ceilings[GroupService] = CeilingHost
	h.policy.Longest[GroupService] = "1h"
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	h.e.Now = func() time.Time { return h.now.Add(90 * time.Minute) }
	assert.True(t, h.run(GroupService, Request{Action: "service.start"}).Refused, "a lowered longest grant ends longer grants")
}

func TestNewStandingGrantLimits(t *testing.T) {
	h := newTestHost(t)
	_, err := NewStandingGrant(h.policy, []Group{GroupPackages}, KindFor, 48*time.Hour, time.Time{}, h.now, "root")
	require.ErrorContains(t, err, "at most 24h0m0s")
	_, err = NewStandingGrant(h.policy, []Group{GroupRemove}, KindFor, time.Hour, time.Time{}, h.now, "root")
	require.ErrorContains(t, err, "only once per operation")
	_, err = NewStandingGrant(h.policy, []Group{GroupService}, KindPermanent, 0, time.Time{}, h.now, "root")
	require.ErrorContains(t, err, "at most 720h0m0s")
	groups, err := ResolveGroups([]string{"install"})
	require.NoError(t, err)
	assert.Equal(t, []Group{GroupService, GroupConfig, GroupPackages}, groups)
}

func (h *testHost) approve(plan *Plan) *Grant {
	plan.Code, plan.Host, plan.Requested = "7Q4M-2KXD", "db2", h.now
	if plan.Expires.IsZero() {
		plan.Expires = h.now.Add(2 * time.Hour)
	}
	require.NoError(h.t, ValidatePlan(plan, h.now))
	g, err := NewOnceGrant(h.policy, plan, h.now, "root")
	require.NoError(h.t, err)
	require.NoError(h.t, SaveGrant(h.e.Paths, g))
	return g
}

func TestOnceGrantAllowsExactlyThePlan(t *testing.T) {
	h := newTestHost(t)
	h.approve(&Plan{OperationID: "op-1", OperationKind: "install", Actions: []PlanAction{
		{Action: "service.restart", Max: 2},
		{Action: "packages.release_line", Args: map[string]string{"line": "psmdb-70"}, Max: 1},
	}})
	assert.True(t, h.run(GroupService, Request{Action: "service.restart", OperationID: "op-2"}).Refused, "another operation")
	assert.True(t, h.run(GroupService, Request{Action: "service.stop", OperationID: "op-1"}).Refused, "not in the plan")
	assert.True(t, h.run(GroupService, Request{Action: "service.restart", OperationID: "op-1"}).OK)
	assert.True(t, h.run(GroupService, Request{Action: "service.restart", OperationID: "op-1"}).OK)
	assert.True(t, h.run(GroupService, Request{Action: "service.restart", OperationID: "op-1"}).Refused, "used up")
	resp := h.run(GroupPackages, Request{Action: "packages.release_line", OperationID: "op-1", Args: map[string]string{"line": "psmdb-80"}})
	assert.True(t, resp.Refused, "a value the plan fixed differently")

	dropped, err := DropGrants(h.e.Paths, DropFilter{OperationID: "op-1"}, AuditRecord{Caller: "pmm-agent", Frontend: FrontendSudo})
	require.NoError(t, err)
	assert.Len(t, dropped, 1)
}

func TestValidatePlan(t *testing.T) {
	now := time.Now()
	p := &Plan{Code: "7Q4M-2KXD", OperationID: "op", Expires: now.Add(25 * time.Hour), Actions: []PlanAction{{Action: "service.start", Max: 1}}}
	require.ErrorContains(t, ValidatePlan(p, now), "longer than")
	p.Expires = now.Add(time.Hour)
	p.Actions[0].Action = "shell.run"
	require.ErrorContains(t, ValidatePlan(p, now), "unknown action")
	p.Actions[0] = PlanAction{Action: "dirs.create", Args: map[string]string{"command": "x"}, Max: 1}
	require.ErrorContains(t, ValidatePlan(p, now), "unknown value command")
	p.Code = "7Q4M-2KXI"
	assert.ErrorContains(t, ValidatePlan(p, now), "code is malformed")
}

func TestApproveRefusesValuesTheHostRulesOut(t *testing.T) {
	h := newTestHost(t)
	for name, tc := range map[string]struct {
		action PlanAction
		want   string
	}{
		"path outside the roots": {
			PlanAction{Action: "dirs.create", Args: map[string]string{"path": "/srv/mongo"}, Max: 1},
			"this host would refuse dirs.create: /srv/mongo is outside the host's path roots " +
				"/var/lib/mongo /var/lib/mongodb /var/log/mongo /var/log/mongodb; a host admin can add one: pmm-operations paths add <root>",
		},
		"unknown release line": {
			PlanAction{Action: "packages.release_line", Args: map[string]string{"line": "psmdb-99"}, Max: 1},
			"this host would refuse packages.release_line: release line psmdb-99 is not one of psmdb-60 psmdb-70 psmdb-80",
		},
		"malformed version": {
			PlanAction{Action: "packages.install", Args: map[string]string{"version": "latest"}, Max: 1},
			"this host would refuse packages.install: version is malformed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewOnceGrant(h.policy, &Plan{OperationID: "op-1", Actions: []PlanAction{tc.action}}, h.now, "root")
			assert.EqualError(t, err, tc.want)
		})
	}

	open := &Plan{OperationID: "op-1", Actions: []PlanAction{{Action: "dirs.create", Max: 1}, {Action: "packages.install", Max: 1}}}
	_, err := NewOnceGrant(h.policy, open, h.now, "root")
	require.NoError(t, err, "a value the plan leaves open is checked when the action runs")
}

func TestConfigWrite(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupConfig)
	resp := h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-1", Args: map[string]string{"sha256": strings.Repeat("a", 64)}})
	assert.Contains(t, resp.Error, "payload")

	sum := h.payload(freshConfig)
	resp = h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-1", Args: map[string]string{"sha256": sum}})
	require.True(t, resp.OK, resp.Error)
	written, err := os.ReadFile(h.e.Paths.MongodConfig)
	require.NoError(t, err)
	assert.Equal(t, freshConfig, string(written))
	info, err := os.Stat(h.e.Paths.MongodConfig)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm(), "a non-root agent's scan must read it")
	rec, err := LoadRecords(h.e.Paths)
	require.NoError(t, err)
	assert.True(t, rec.Files[h.e.Paths.MongodConfig].Created)

	for name, cfg := range map[string]string{
		"not on the allowlist":    freshConfig + "setParameter:\n  enableTestCommands: true\n",
		"can only be false":       freshConfig + "setParameter:\n  enableLocalhostAuthBypass: true\n",
		"outside the host's path": strings.Replace(freshConfig, "/var/lib/mongo", "/etc/cron.d", 1),
		"repeats the key":         freshConfig + "net:\n  port: 1\n",
		"anchor, alias or tag":    "net: &a\n  port: 1\nstorage: *a\n",
		"pidFilePath must be":     strings.Replace(freshConfig, "/var/run/mongod.pid", "/etc/passwd", 1),
	} {
		resp = h.run(GroupConfig, Request{Action: "config.write", Args: map[string]string{"sha256": h.payload(cfg)}})
		assert.True(t, resp.Refused, name)
		assert.Contains(t, resp.Error, name)
	}
}

func TestConfigSecurityChangeNeedsPlan(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupConfig)
	require.True(t, h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-1", Args: map[string]string{"sha256": h.payload(freshConfig)}}).OK)
	dbPath := filepath.Join(h.e.Paths.Root, "var/lib/mongo")
	require.NoError(t, os.MkdirAll(dbPath, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dbPath, "WiredTiger"), []byte("x"), 0o600))

	withAuth := freshConfig + "security:\n  authorization: enabled\n  keyFile: /etc/mongod.key\n" +
		"setParameter:\n  enableLocalhostAuthBypass: false\n"
	resp := h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-1", Args: map[string]string{"sha256": h.payload(withAuth)}})
	require.True(t, resp.OK, "turning authorization on is allowed under a standing grant: %s", resp.Error)

	reopened := strings.Replace(withAuth, "setParameter:\n  enableLocalhostAuthBypass: false\n", "", 1)
	resp = h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-2", Args: map[string]string{"sha256": h.payload(reopened)}})
	assert.True(t, resp.Refused, "opening the localhost exception again needs a plan")

	open := strings.Replace(withAuth, "authorization: enabled", "authorization: disabled", 1)
	resp = h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-2", Args: map[string]string{"sha256": h.payload(open)}})
	assert.True(t, resp.Refused)
	assert.Contains(t, resp.Error, "needs a once grant")

	h.approve(&Plan{OperationID: "op-2", Actions: []PlanAction{{Action: "config.write", Max: 1}}})
	resp = h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-2", Args: map[string]string{"sha256": h.payload(open)}})
	assert.True(t, resp.OK, resp.Error)
}

func TestKeyFile(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupConfig)
	key := strings.Repeat("c2VjcmV0", 8)
	require.True(t, h.run(GroupConfig, Request{Action: "keyfile.write", OperationID: "op-1", Args: map[string]string{"sha256": h.payload(key)}}).OK)
	st, err := os.Stat(h.e.Paths.MongodKey)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o400), st.Mode().Perm())
	resp := h.run(GroupConfig, Request{Action: "keyfile.write", OperationID: "op-2", Args: map[string]string{"sha256": h.payload(key + "AA")}})
	assert.Contains(t, resp.Error, "replacing an existing keyFile needs a once grant")
	resp = h.run(GroupConfig, Request{Action: "keyfile.write", OperationID: "op-1", Args: map[string]string{"sha256": h.payload(key + "BB")}})
	assert.True(t, resp.OK, "a retry by the operation that created it: %s", resp.Error)
	resp = h.run(GroupConfig, Request{Action: "keyfile.write", Args: map[string]string{"sha256": h.payload("not base64!")}})
	assert.Contains(t, resp.Error, "base64")
}

func TestDirsAndOwnRollback(t *testing.T) {
	h := newTestHost(t)
	h.policy.PathRoots = []string{"/var/lib/mongo"}
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	h.grant(KindFor, time.Hour, GroupService, GroupConfig, GroupPackages)
	resp := h.run(GroupConfig, Request{Action: "dirs.create", OperationID: "op-1", Args: map[string]string{"path": "/var/lib/mongo/rs0"}})
	require.True(t, resp.OK, resp.Error)
	assert.DirExists(t, filepath.Join(h.e.Paths.Root, "var/lib/mongo/rs0"))
	resp = h.run(GroupConfig, Request{Action: "dirs.create", Args: map[string]string{"path": "/var/lib/other"}})
	assert.Contains(t, resp.Error, "outside the host's path roots")
	resp = h.run(GroupConfig, Request{Action: "dirs.create", Args: map[string]string{"path": "/var/lib/mongo/../../etc"}})
	assert.Contains(t, resp.Error, "outside the host's path roots")

	require.NoError(t, os.WriteFile(filepath.Join(h.e.Paths.Root, "var/lib/mongo/rs0/data"), []byte("x"), 0o600))
	resp = h.run(GroupRemove, Request{Action: "remove.data", OperationID: "op-2", Args: map[string]string{"path": "/var/lib/mongo/rs0"}})
	assert.True(t, resp.Refused, "another operation's folder needs mongodb-remove")
	h.runner.isActive = "active"
	resp = h.run(GroupRemove, Request{Action: "remove.data", OperationID: "op-1", Args: map[string]string{"path": "/var/lib/mongo/rs0"}})
	assert.Contains(t, resp.Error, "only while it is stopped")
	h.runner.isActive = "inactive"
	resp = h.run(GroupRemove, Request{Action: "remove.data", OperationID: "op-1", Args: map[string]string{"path": "/var/lib/mongo/rs0"}})
	require.True(t, resp.OK, resp.Error)
	assert.Contains(t, resp.Receipt.GrantID, "own-rollback:")
	assert.NoDirExists(t, filepath.Join(h.e.Paths.Root, "var/lib/mongo/rs0"))
}

func TestOwnRollbackOfAFile(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupConfig)
	require.True(t, h.run(GroupConfig, Request{Action: "config.write", OperationID: "op-1", Args: map[string]string{"sha256": h.payload(freshConfig)}}).OK)
	assert.True(t, h.run(GroupRemove, Request{Action: "remove.config", OperationID: "op-2"}).Refused)
	resp := h.run(GroupRemove, Request{Action: "remove.config", OperationID: "op-1"})
	require.True(t, resp.OK, resp.Error)
	assert.NoFileExists(t, h.e.Paths.MongodConfig)
}

func TestRemoveLeavesFilesItDidNotWrite(t *testing.T) {
	h := newTestHost(t)
	h.approve(&Plan{OperationID: "op-9", Actions: []PlanAction{{Action: "remove.config", Max: 1}}})
	require.NoError(t, os.WriteFile(h.e.Paths.MongodConfig, []byte("net:\n  port: 1\n"), 0o644))
	resp := h.run(GroupRemove, Request{Action: "remove.config", OperationID: "op-9"})
	assert.Contains(t, resp.Error, "was not written by the helper")
	assert.FileExists(t, h.e.Paths.MongodConfig)
}

func TestAuditFailureStopsTheAction(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupService)
	require.NoError(t, os.WriteFile(h.e.Paths.Audit, nil, 0o644))
	resp := h.run(GroupService, Request{Action: "service.restart"})
	assert.True(t, resp.Refused)
	assert.Contains(t, resp.Error, "audit record could not be written")
	assert.NotContains(t, h.runner.calls, "systemctl restart mongod.service")
}

func TestDropWorksWithoutAPolicy(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupService)
	require.NoError(t, os.Chmod(h.e.Paths.Policy, 0o666))
	resp := h.e.Handle(t.Context(), Envelope{Verb: VerbDrop, Request: json.RawMessage(`{"all":true}`)}, Caller{UID: 0, Frontend: FrontendRoot})
	require.True(t, resp.OK, resp.Error)
	assert.Len(t, resp.Dropped, 1)
	resp = h.run(GroupService, Request{Action: "service.restart"})
	assert.True(t, resp.Refused)
}

func TestDropRecordsThePMMUser(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupService)
	drop := func(req string) Response {
		return h.e.Handle(t.Context(), Envelope{Verb: VerbDrop, Request: json.RawMessage(req)}, h.agent())
	}
	assert.True(t, drop(`{"all":true,"pmm_user":"ad\u0007min"}`).Refused, "a control character")
	assert.True(t, drop(`{"all":true,"pmm_user":"`+strings.Repeat("a", 129)+`"}`).Refused, "too long")
	assert.True(t, drop(`{"pmm_user":"admin"}`).Refused, "selects nothing")

	resp := drop(`{"all":true,"pmm_user":"Zoë Admin"}`)
	require.True(t, resp.OK, resp.Error)
	assert.Len(t, resp.Dropped, 1)
	data, err := os.ReadFile(h.e.Paths.Audit)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var rec AuditRecord
	require.NoError(t, json.Unmarshal([]byte(lines[len(lines)-1]), &rec))
	assert.Equal(t, "drop", rec.Event)
	assert.Equal(t, "pmm-agent", rec.Caller)
	assert.Equal(t, "Zoë Admin", rec.PMMUser)
}

func TestDropOfAPermanentGrantNeedsConfirming(t *testing.T) {
	h := newTestHost(t)
	h.policy.Longest[GroupService] = LongestPermanent
	require.NoError(t, SavePolicy(h.e.Paths, h.policy))
	standing := h.grant(KindFor, time.Hour, GroupConfig)
	permanent := h.grant(KindPermanent, 0, GroupService)
	drop := func(req string) Response {
		return h.e.Handle(t.Context(), Envelope{Verb: VerbDrop, Request: json.RawMessage(req)}, h.agent())
	}
	lastAudit := func() AuditRecord {
		data, err := os.ReadFile(h.e.Paths.Audit)
		require.NoError(t, err)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		var rec AuditRecord
		require.NoError(t, json.Unmarshal([]byte(lines[len(lines)-1]), &rec))
		return rec
	}

	resp := drop(`{"all":true,"pmm_user":"admin"}`)
	assert.True(t, resp.Refused, "drop all takes the permanent grant too")
	assert.Contains(t, resp.Error, permanent.ID)
	rec := lastAudit()
	assert.Equal(t, "refused", rec.Event)
	assert.Equal(t, permanent.ID, rec.GrantID)
	assert.Equal(t, "admin", rec.PMMUser)
	for _, req := range []string{`{"grant_id":"` + permanent.ID + `"}`, `{"groups":["mongodb-service"]}`} {
		resp = drop(req)
		assert.True(t, resp.Refused, req)
		assert.Contains(t, resp.Error, permanent.ID, req)
	}
	grants, err := LoadGrants(h.e.Paths)
	require.NoError(t, err)
	assert.Len(t, grants, 2, "a refused drop drops nothing")

	resp = drop(`{"grant_id":"` + standing.ID + `"}`)
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, []string{standing.ID}, resp.Dropped, "a grant that is not permanent needs no confirming")
	resp = drop(`{"all":true,"pmm_user":"admin","confirm_permanent":true}`)
	require.True(t, resp.OK, resp.Error)
	assert.Equal(t, []string{permanent.ID}, resp.Dropped)
	assert.Equal(t, "drop", lastAudit().Event)
}

func TestCheckReportsGrants(t *testing.T) {
	h := newTestHost(t)
	h.grant(KindFor, time.Hour, GroupService, GroupConfig)
	resp := h.e.Handle(t.Context(), Envelope{Verb: VerbCheck}, h.agent())
	require.True(t, resp.OK)
	assert.Equal(t, []Group{GroupService, GroupConfig}, resp.Check.Granted)
	assert.Equal(t, "pmm-agent", resp.Check.Caller)
	assert.Len(t, resp.Check.Grants, 1)
	assert.Equal(t, DefaultPathRoots, resp.Check.PathRoots)
	resp = h.e.Handle(t.Context(), Envelope{Verb: VerbCheck}, Caller{UID: h.policy.UID, Frontend: FrontendSocket})
	assert.True(t, resp.OK, "check is read-only, so the socket front may ask it too")
}

func TestSudoRulesAreExact(t *testing.T) {
	h := newTestHost(t)
	rules := SudoRules(DefaultPaths, h.policy)
	assert.NotContains(t, rules, "*")
	assert.Contains(t, rules, "/usr/libexec/pmm-operations/helper run mongodb-config")
	assert.NotContains(t, rules, "serve")
}

func TestPathRootValidation(t *testing.T) {
	require.NoError(t, ValidatePathRoot("/data/mongo"))
	require.Error(t, ValidatePathRoot("/var/lib"))
	require.Error(t, ValidatePathRoot("/usr/local/percona/pmm"))
	require.Error(t, ValidatePathRoot("/etc/mongo"))
	assert.Error(t, ValidatePathRoot("relative"))
}
