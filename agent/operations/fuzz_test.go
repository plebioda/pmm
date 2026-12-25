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
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// FuzzHandle sends any bytes as a request from the service account of a host that granted nothing.
func FuzzHandle(f *testing.F) {
	for _, seed := range []string{
		`{"action":"service.restart","operation_id":"op-1"}`,
		`{"action":"remove.data","args":{"path":"/var/lib/mongo"}}`,
		`{"action":"config.write","args":{"sha256":"../../etc/shadow"}}`,
		`{"action":"service.stop","action":"service.start"}`,
		`{"all":true}`, `[[[[[[[[[[[[[[[[[[`, "\x00", "",
	} {
		f.Add(seed)
	}
	h := newTestHost(f)
	f.Fuzz(func(t *testing.T, request string) {
		for _, group := range Groups {
			resp := h.e.Handle(t.Context(), Envelope{Verb: VerbRun, Group: group, Request: json.RawMessage(request)}, h.agent())
			require.True(t, resp.Refused, "nothing is granted, so nothing may run: %s", resp.Error)
		}
		assert.Empty(t, h.runner.calls)
		h.e.Handle(t.Context(), Envelope{Verb: VerbDrop, Request: json.RawMessage(request)}, h.agent())
	})
}

// FuzzParseConfig checks that a config the helper accepts holds only allowlisted keys and paths under the roots.
func FuzzParseConfig(f *testing.F) {
	for _, seed := range []string{
		freshConfig, "a: &x 1\nb: *x\n", "<<: {a: 1}\n", "storage:\n  dbPath: /var/lib/mongo/../../../etc\n",
		"net: {port: 1, port: 2}\n", "security: !!binary aGk=\n", "setParameter:\n  enableTestCommands: 1\n",
	} {
		f.Add(seed)
	}
	const keyFile = "/etc/mongod.key"
	f.Fuzz(func(t *testing.T, config string) {
		cfg, err := parseConfig([]byte(config))
		if err != nil {
			return
		}
		for k := range cfg {
			require.True(t, slices.Contains(configAllowlist, k), k)
		}
		if checkConfigValues(cfg, DefaultPathRoots, keyFile) != nil {
			return
		}
		if path, ok := cfg["storage.dbPath"]; ok {
			require.Equal(t, filepath.Clean(path), path)
			require.True(t, slices.ContainsFunc(DefaultPathRoots, func(r string) bool {
				return path == r || strings.HasPrefix(path, r+"/")
			}), path)
		}
	})
}

// FuzzPlan checks that a plan the helper would show an admin never carries a control character into the terminal.
func FuzzPlan(f *testing.F) {
	f.Add(`{"code":"7Q4M-2KXD","operation_id":"op-1","actions":[{"action":"service.stop","max":1,"why":"a\u001b[2Jb"}]}`)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data string) {
		var plan Plan
		if DecodeStrict([]byte(data), &plan) != nil {
			return
		}
		if plan.Expires.IsZero() {
			plan.Expires = now.Add(time.Hour)
		}
		if ValidatePlan(&plan, now) != nil {
			return
		}
		for _, r := range DescribePlan(&plan) {
			require.False(t, r != '\n' && (r < 0x20 || r == 0x7f), "control character %U", r)
		}
	})
}
