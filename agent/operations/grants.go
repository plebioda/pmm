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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// GrantKind is how a grant was made and when it ends.
type GrantKind string

// The grant kinds.
const (
	KindOnce      GrantKind = "once"
	KindFor       GrantKind = "for"
	KindDefault   GrantKind = "default"
	KindPermanent GrantKind = "permanent"
)

// PlanAction is one action a once grant allows, with the values it must have and how often it may run.
type PlanAction struct {
	Action string            `json:"action"`
	Args   map[string]string `json:"args,omitempty"`
	Max    int               `json:"max"`
	Why    string            `json:"why,omitempty"`
}

// Plan is one host's part of an operation, as PMM worked it out and the host admin approved it.
type Plan struct {
	Code          string       `json:"code"`
	OperationID   string       `json:"operation_id"`
	OperationKind string       `json:"operation_kind"`
	Host          string       `json:"host"`
	Requested     time.Time    `json:"requested"`
	Expires       time.Time    `json:"expires"`
	Actions       []PlanAction `json:"actions"`
}

var (
	codePattern = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// ValidatePlan refuses a plan that names unknown actions, runs too long or allows too much.
func ValidatePlan(p *Plan, now time.Time) error {
	if !codePattern.MatchString(p.Code) {
		return errors.New("plan code is malformed")
	}
	if !idPattern.MatchString(p.OperationID) {
		return errors.New("plan operation id is malformed")
	}
	if !p.Expires.After(now) {
		return errors.New("plan has expired")
	}
	if p.Expires.Sub(now) > maxPlanLength {
		return fmt.Errorf("plan lasts longer than %s", maxPlanLength)
	}
	if len(p.Actions) == 0 || len(p.Actions) > maxPlanActions {
		return errors.New("plan must list between 1 and 64 actions")
	}
	for _, a := range p.Actions {
		def, ok := Actions[a.Action]
		if !ok {
			return fmt.Errorf("plan names an unknown action %s", Sanitize(a.Action))
		}
		if a.Max < 1 || a.Max > maxPlanUses {
			return fmt.Errorf("plan allows %s between 1 and %d times only", a.Action, maxPlanUses)
		}
		for k := range a.Args {
			if !slices.Contains(def.Args, k) {
				return fmt.Errorf("plan fixes an unknown value %s for %s", Sanitize(k), a.Action)
			}
		}
	}
	return nil
}

// Grant allows groups, or for a once grant exactly a plan, until it ends.
type Grant struct {
	ID            string         `json:"id"`
	Groups        []Group        `json:"groups"`
	Kind          GrantKind      `json:"kind"`
	Plan          *Plan          `json:"plan,omitempty"`
	Used          map[string]int `json:"used,omitempty"`
	Created       time.Time      `json:"created"`
	Ends          time.Time      `json:"ends"`
	By            string         `json:"by"`
	From          string         `json:"from"`
	HelperVersion string         `json:"helper_version"`
}

// Active reports whether the grant has not ended at now.
func (g *Grant) Active(now time.Time) bool {
	if g.Kind == KindPermanent {
		return true
	}
	return now.Before(g.Ends)
}

// coversStanding reports whether a standing grant allows group under the current policy.
func (g *Grant) coversStanding(group Group, p *Policy, now time.Time) bool {
	if g.Kind == KindOnce || !g.Active(now) || !slices.Contains(g.Groups, group) {
		return false
	}
	if p.Ceilings[group] == CeilingOff {
		return false
	}
	limit, err := ParseLongest(p.Longest[group])
	if err != nil || limit.Once {
		return false
	}
	if limit.Permanent {
		return true
	}
	if g.Kind == KindPermanent {
		return false
	}
	return !now.After(g.Created.Add(limit.Duration))
}

// planAction returns the plan's entry that allows action with args, if any uses remain.
func (g *Grant) planAction(action string, args map[string]string, operationID string, now time.Time) (string, bool) {
	if g.Kind != KindOnce || g.Plan == nil || !g.Active(now) || g.Plan.OperationID != operationID {
		return "", false
	}
	for i, a := range g.Plan.Actions {
		if a.Action != action {
			continue
		}
		matches := true
		for k, v := range a.Args {
			if args[k] != v {
				matches = false
				break
			}
		}
		key := fmt.Sprintf("%d:%s", i, a.Action)
		if matches && g.Used[key] < a.Max {
			return key, true
		}
	}
	return "", false
}

func grantPath(paths Paths, id string) string {
	return filepath.Join(paths.Grants, id+".json")
}

// SaveGrant writes a grant as a root-only file.
func SaveGrant(paths Paths, g *Grant) error {
	if !idPattern.MatchString(g.ID) {
		return errors.New("grant id is malformed")
	}
	data, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(grantPath(paths, g.ID), append(data, '\n'), modePrivate, paths.RootUID, paths.RootGID)
}

// LoadGrants reads every grant; a grant file that is not root-owned or not valid is an error.
func LoadGrants(paths Paths) ([]*Grant, error) {
	err := checkRootOwned(paths.Grants, paths.RootUID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(paths.Grants)
	if err != nil {
		return nil, err
	}
	var grants []*Grant
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := readSecure(filepath.Join(paths.Grants, e.Name()), paths.RootUID, maxGrantBytes, true)
		if err != nil {
			return nil, err
		}
		var g Grant
		err = DecodeStrict(data, &g)
		if err != nil {
			return nil, fmt.Errorf("grant %s: %w", e.Name(), err)
		}
		if g.ID+".json" != e.Name() {
			return nil, fmt.Errorf("grant %s names another id", e.Name())
		}
		grants = append(grants, &g)
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Created.Before(grants[j].Created) })
	return grants, nil
}

// DeleteGrant removes one grant.
func DeleteGrant(paths Paths, id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("grant id is malformed")
	}
	err := os.Remove(grantPath(paths, id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(paths.Grants)
}

// DropFilter selects grants to drop; an empty filter selects nothing.
type DropFilter struct {
	All         bool    `json:"all,omitempty"`
	GrantID     string  `json:"grant_id,omitempty"`
	OperationID string  `json:"operation_id,omitempty"`
	Groups      []Group `json:"groups,omitempty"`
}

// DropRequest is a drop as pmm-agent sends it: what to drop, the PMM user who asked for it, and
// whether that user confirmed dropping a permanent grant.
type DropRequest struct {
	DropFilter

	PMMUser          string `json:"pmm_user,omitempty"`
	ConfirmPermanent bool   `json:"confirm_permanent,omitempty"`
}

// maxPMMUser is the longest PMM user name a drop may carry, in characters.
const maxPMMUser = 128

// ValidatePMMUser refuses a PMM user name the audit could not show as it was sent.
func ValidatePMMUser(name string) error {
	if utf8.RuneCountInString(name) > maxPMMUser {
		return fmt.Errorf("pmm_user is longer than %d characters", maxPMMUser)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("pmm_user holds a character that cannot be shown (%U)", r)
		}
	}
	return nil
}

// Matches reports whether the filter selects g.
func (f DropFilter) Matches(g *Grant) bool {
	switch {
	case f.All:
		return true
	case f.GrantID != "":
		return g.ID == f.GrantID
	case f.OperationID != "":
		return g.Plan != nil && g.Plan.OperationID == f.OperationID
	case len(f.Groups) > 0:
		for _, group := range f.Groups {
			if slices.Contains(g.Groups, group) {
				return true
			}
		}
	}
	return false
}

// permanentSelected returns the id of a permanent grant f selects, or empty when it selects none.
func permanentSelected(grants []*Grant, f DropFilter) string {
	for _, g := range grants {
		if g.Kind == KindPermanent && f.Matches(g) {
			return g.ID
		}
	}
	return ""
}

// Empty reports whether the filter selects nothing.
func (f DropFilter) Empty() bool {
	return !f.All && f.GrantID == "" && f.OperationID == "" && len(f.Groups) == 0
}

// GroupsOfPlan lists the groups a plan's actions belong to.
func GroupsOfPlan(p *Plan) []Group {
	var groups []Group
	for _, a := range p.Actions {
		g := Actions[a.Action].Group
		if !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	return groups
}
