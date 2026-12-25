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
	"fmt"
	"os"
	"os/user"
	"strconv"
	"time"
)

// GrantSummary is a grant as check reports it.
type GrantSummary struct {
	ID          string     `json:"id"`
	Groups      []Group    `json:"groups"`
	Kind        GrantKind  `json:"kind"`
	Created     time.Time  `json:"created"`
	Ends        *time.Time `json:"ends,omitempty"`
	By          string     `json:"by"`
	OperationID string     `json:"operation_id,omitempty"`
	Code        string     `json:"code,omitempty"`
}

// CheckResult tells PMM whether the helper works and what this host has granted; it changes nothing.
type CheckResult struct {
	Version      string            `json:"version"`
	HelperSHA256 string            `json:"helper_sha256"`
	PolicySHA256 string            `json:"policy_sha256,omitempty"`
	PolicyError  string            `json:"policy_error,omitempty"`
	Caller       string            `json:"caller"`
	Frontend     string            `json:"frontend"`
	Account      string            `json:"account,omitempty"`
	Elevation    string            `json:"elevation,omitempty"`
	Ceilings     map[Group]Ceiling `json:"ceilings,omitempty"`
	Longest      map[Group]string  `json:"longest,omitempty"`
	PathRoots    []string          `json:"path_roots,omitempty"`
	Granted      []Group           `json:"granted"`
	Grants       []GrantSummary    `json:"grants"`
	// Unrecorded says an Operations install is on the host that the helper's records do not hold.
	Unrecorded bool           `json:"unrecorded,omitempty"`
	History    []HistoryEntry `json:"history,omitempty"`
	Host       string         `json:"host"`
	Now        time.Time      `json:"now"`
}

func (e *Engine) check(c Caller, p *Policy, policyHash string, policyErr error) *CheckResult {
	now := e.Now().UTC()
	res := &CheckResult{
		Version:  Version,
		Caller:   e.callerName(c, p),
		Frontend: c.Frontend,
		Granted:  []Group{},
		Grants:   []GrantSummary{},
		Host:     hostName(),
		Now:      now,
	}
	self, err := os.Executable()
	if err == nil {
		res.HelperSHA256 = fileSHA256(self)
	}
	if policyErr != nil {
		res.PolicyError = policyErr.Error()
		return res
	}
	res.PolicySHA256, res.Account, res.Elevation = policyHash, p.Account, p.Elevation
	res.Ceilings, res.Longest, res.PathRoots = p.Ceilings, p.Longest, p.PathRoots
	rec, err := LoadRecords(e.Paths)
	if err == nil {
		_, recorded := rec.Files[e.Paths.Marker]
		res.Unrecorded = !recorded && pathExists(e.Paths.Marker)
	}
	// The history is information only, so an unreadable audit file does not hide the grants.
	res.History, _ = History(e.Paths)
	grants, err := LoadGrants(e.Paths)
	if err != nil {
		res.PolicyError = "grants: " + err.Error()
		return res
	}
	for _, g := range grants {
		if !g.Active(now) {
			continue
		}
		s := GrantSummary{ID: g.ID, Groups: g.Groups, Kind: g.Kind, Created: g.Created, By: g.By}
		if g.Kind != KindPermanent {
			ends := g.Ends
			s.Ends = &ends
		}
		if g.Plan != nil {
			s.OperationID, s.Code = g.Plan.OperationID, g.Plan.Code
		}
		res.Grants = append(res.Grants, s)
	}
	for _, group := range Groups {
		for _, g := range grants {
			if g.coversStanding(group, p, now) {
				res.Granted = append(res.Granted, group)
				break
			}
		}
	}
	return res
}

// mongodAccount returns the uid and gid mongod runs as.
func (e *Engine) mongodAccount() (int, int, error) {
	if e.LookupUser != nil {
		return e.LookupUser(mongodUser)
	}
	return LookupUser(mongodUser)
}

// LookupUser returns an account's uid and primary gid.
func LookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("account %s: %w", name, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}
