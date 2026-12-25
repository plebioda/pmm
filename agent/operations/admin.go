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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

// SudoRules returns the static sudo rules for the policy's account: fixed command lines, no wildcards.
func SudoRules(paths Paths, p *Policy) string {
	h := paths.Helper
	cmds := make([]string, 0, len(Groups)+len([]string{VerbCheck, VerbDrop}))
	for _, g := range Groups {
		cmds = append(cmds, h+" run "+string(g))
	}
	cmds = append(cmds, h+" check", h+" drop")
	return fmt.Sprintf("# Written by pmm-operations setup. The helper checks every action against this host's grants.\n"+
		"Defaults!%s !requiretty\n%s ALL=(root) NOPASSWD: %s\n", h, p.Account, strings.Join(cmds, ", "))
}

// Units returns the systemd units of the executor and the expiry timer, by file name.
func Units(paths Paths, accountGroup string) map[string]string {
	return map[string]string{
		"pmm-operations.socket": fmt.Sprintf(`[Unit]
Description=Privileged Operations actions for pmm-agent

[Socket]
ListenStream=%s
SocketUser=root
SocketGroup=%s
SocketMode=0660
Accept=yes
MaxConnections=16
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, paths.Socket, accountGroup),
		"pmm-operations@.service": fmt.Sprintf(`[Unit]
Description=One privileged Operations action for pmm-agent

[Service]
Type=oneshot
User=root
ExecStart=%s serve
StandardInput=socket
StandardOutput=socket
StandardError=journal
WorkingDirectory=/
UMask=0077
TimeoutStartSec=25min
`, paths.Helper),
		"pmm-operations-expire.service": fmt.Sprintf(`[Unit]
Description=Remove expired Operations grants

[Service]
Type=oneshot
ExecStart=%s expire
`, paths.Admin),
		"pmm-operations-expire.timer": `[Unit]
Description=Remove expired Operations grants every five minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
`,
	}
}

// PrepareLayout creates the helper's folders with their owners and modes.
func PrepareLayout(paths Paths, p *Policy) error {
	dirs := []struct {
		path string
		mode os.FileMode
		uid  int
		gid  int
	}{
		{paths.ConfDir, 0o755, paths.RootUID, paths.RootGID},
		{paths.StateDir, 0o700, paths.RootUID, paths.RootGID},
		{paths.Grants, 0o700, paths.RootUID, paths.RootGID},
		{paths.Kept, 0o700, paths.RootUID, paths.RootGID},
		{paths.AuditDir, 0o700, paths.RootUID, paths.RootGID},
		{paths.SpoolRoot, 0o755, paths.RootUID, paths.RootGID},
		{paths.Spool, 0o700, p.UID, p.GID},
		{paths.Requests, 0o700, p.UID, p.GID},
		{paths.Payloads, 0o700, p.UID, p.GID},
	}
	for _, d := range dirs {
		err := os.MkdirAll(d.path, d.mode)
		if err != nil {
			return err
		}
		err = os.Chown(d.path, d.uid, d.gid)
		if err != nil {
			return err
		}
		err = os.Chmod(d.path, d.mode)
		if err != nil {
			return err
		}
	}
	return nil
}

// EnsureHostKey creates the host's ECDSA P-256 key once; PMM-signed grants in phase 2 are bound to it.
func EnsureHostKey(paths Paths) (string, error) {
	if !pathExists(paths.HostKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return "", err
		}
		err = writeAtomic(paths.HostKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), modePrivate, paths.RootUID, paths.RootGID)
		if err != nil {
			return "", err
		}
	}
	data, err := readSecure(paths.HostKey, paths.RootUID, maxHostKeyBytes, true)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", errors.New("host key is not PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return sha256Hex(spki), nil
}

// ResolveGroups expands presets and group names, refusing unknown ones.
func ResolveGroups(names []string) ([]Group, error) {
	var out []Group
	for _, n := range names {
		for part := range strings.SplitSeq(n, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			groups, ok := Presets[part]
			if !ok {
				if !slices.Contains(Groups, Group(part)) {
					return nil, fmt.Errorf("unknown group or preset %s (groups: %s; presets: install, manage, upgrade, uninstall, all)",
						Sanitize(part), joinGroups(Groups))
				}
				groups = []Group{Group(part)}
			}
			for _, g := range groups {
				if !slices.Contains(out, g) {
					out = append(out, g)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one group or preset")
	}
	sort.Slice(out, func(i, j int) bool { return slices.Index(Groups, out[i]) < slices.Index(Groups, out[j]) })
	return out, nil
}

func joinGroups(groups []Group) string {
	s := make([]string, len(groups))
	for i, g := range groups {
		s[i] = string(g)
	}
	return strings.Join(s, ", ")
}

// NewStandingGrant checks a standing grant against the policy and returns it, not yet saved.
func NewStandingGrant(p *Policy, groups []Group, kind GrantKind, length time.Duration, until time.Time, now time.Time, by string) (*Grant, error) {
	g := &Grant{ID: randomID(), Groups: groups, Kind: kind, Created: now.UTC(), By: by, From: hostName(), HelperVersion: Version}
	switch kind {
	case KindFor:
		if !until.IsZero() {
			length = until.Sub(now)
		}
		if length <= 0 {
			return nil, errors.New("the grant would end in the past")
		}
		g.Ends = now.Add(length).UTC()
	case KindDefault:
		d, err := time.ParseDuration(p.DefaultLength)
		if err != nil {
			return nil, err
		}
		length = d
		g.Ends = now.Add(d).UTC()
	case KindPermanent:
	default:
		return nil, errors.New("a standing grant is for, until, default or permanent")
	}
	for _, group := range groups {
		if p.Ceilings[group] == CeilingOff {
			return nil, fmt.Errorf("%s is off on this host; raise its ceiling first: pmm-operations ceiling %s host", group, group)
		}
		limit, err := ParseLongest(p.Longest[group])
		if err != nil {
			return nil, err
		}
		switch {
		case limit.Once:
			return nil, fmt.Errorf("%s may be granted only once per operation on this host (approve the operation's code instead)", group)
		case kind == KindPermanent && !limit.Permanent:
			return nil, fmt.Errorf("%s may be granted for at most %s on this host", group, limit.Duration)
		case !limit.Permanent && length > limit.Duration:
			return nil, fmt.Errorf("%s may be granted for at most %s on this host", group, limit.Duration)
		}
	}
	return g, nil
}

// LoadRequest reads a plan pmm-agent left in its spool for the host admin to approve; it is untrusted.
func LoadRequest(paths Paths, p *Policy, code string, now time.Time) (*Plan, error) {
	if !codePattern.MatchString(code) {
		return nil, errors.New("the code looks like 7Q4M-2KXD")
	}
	data, err := readSecure(filepath.Join(paths.Requests, code+".json"), p.UID, maxGrantBytes, false)
	if err != nil {
		return nil, fmt.Errorf("no request with that code from %s on this host: %w", p.Account, err)
	}
	var plan Plan
	err = DecodeStrict(data, &plan)
	if err != nil {
		return nil, fmt.Errorf("the request is malformed: %w", err)
	}
	if plan.Code != code {
		return nil, errors.New("the request names another code")
	}
	err = ValidatePlan(&plan, now)
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

// checkPlanValues refuses a plan that fixes a value its action would refuse on this host.
func checkPlanValues(plan *Plan, p *Policy) error {
	for _, a := range plan.Actions {
		check := Actions[a.Action].checkArgs
		if check == nil {
			continue
		}
		err := check(p, a.Args)
		if err != nil {
			return fmt.Errorf("this host would refuse %s: %w", a.Action, err)
		}
	}
	return nil
}

// NewOnceGrant turns an approved plan into a once grant, not yet saved.
func NewOnceGrant(p *Policy, plan *Plan, now time.Time, by string) (*Grant, error) {
	groups := GroupsOfPlan(plan)
	for _, g := range groups {
		if p.Ceilings[g] == CeilingOff {
			return nil, fmt.Errorf("%s is off on this host; raise its ceiling first: pmm-operations ceiling %s host", g, g)
		}
	}
	err := checkPlanValues(plan, p)
	if err != nil {
		return nil, err
	}
	return &Grant{
		ID: randomID(), Groups: groups, Kind: KindOnce, Plan: plan, Created: now.UTC(), Ends: plan.Expires.UTC(),
		By: by, From: hostName(), HelperVersion: Version,
	}, nil
}

// ExpireGrants removes grants that have ended and audits each.
func ExpireGrants(paths Paths, now time.Time) ([]string, error) {
	grants, err := LoadGrants(paths)
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, g := range grants {
		if g.Active(now) {
			continue
		}
		err = DeleteGrant(paths, g.ID)
		if err != nil {
			return gone, err
		}
		gone = append(gone, g.ID)
		_ = Audit(paths, AuditRecord{Event: "expire", Caller: "root", GrantID: g.ID, Result: "ok"})
	}
	return gone, nil
}

// DescribePlan renders a plan for the host admin, with untrusted text sanitized.
func DescribePlan(plan *Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Operation  %s (%s)\nHost part  %s\nCode       %s\nExpires    %s\n\nActions this host would allow, each at most the given number of times:\n",
		Sanitize(plan.OperationID), Sanitize(plan.OperationKind), Sanitize(plan.Host), plan.Code, plan.Expires.UTC().Format(time.RFC3339))
	for _, a := range plan.Actions {
		def := Actions[a.Action]
		keys := make([]string, 0, len(a.Args))
		for k := range a.Args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var values strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&values, " %s=%s", k, Sanitize(a.Args[k]))
		}
		fmt.Fprintf(&b, "  %-22s x%d  [%s]%s\n      %s\n", a.Action, a.Max, def.Group, values.String(), def.Describe)
		if a.Why != "" {
			fmt.Fprintf(&b, "      PMM says: %s\n", Sanitize(a.Why))
		}
	}
	return b.String()
}
