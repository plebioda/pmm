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
	"path/filepath"
	"slices"
	"time"
)

// Elevation paths.
const (
	ElevationSudo   = "sudo"
	ElevationSocket = "socket"
)

// Policy is the host admin's root-owned policy.
type Policy struct {
	Account       string            `json:"account"`
	UID           int               `json:"uid"`
	GID           int               `json:"gid"`
	Elevation     string            `json:"elevation"`
	Ceilings      map[Group]Ceiling `json:"ceilings"`
	Longest       map[Group]string  `json:"longest"`
	DefaultLength string            `json:"default_length"`
	PathRoots     []string          `json:"path_roots"`
	Changed       time.Time         `json:"changed"`
}

// DefaultPolicy returns the policy setup writes for account.
func DefaultPolicy(account string, uid, gid int, elevation string, now time.Time) Policy {
	p := Policy{
		Account:       account,
		UID:           uid,
		GID:           gid,
		Elevation:     elevation,
		Ceilings:      make(map[Group]Ceiling),
		Longest:       make(map[Group]string),
		DefaultLength: "4h",
		PathRoots:     slices.Clone(DefaultPathRoots),
		Changed:       now.UTC(),
	}
	for _, g := range Groups {
		p.Ceilings[g] = CeilingHost
		p.Longest[g] = defaultLongest[g]
	}
	return p
}

// Validate refuses a policy with unknown groups or values.
func (p *Policy) Validate() error {
	if p.Account == "" || p.UID <= 0 {
		return errors.New("policy names no service account")
	}
	if p.Elevation != ElevationSudo && p.Elevation != ElevationSocket {
		return errors.New("policy elevation must be sudo or socket")
	}
	for _, g := range Groups {
		switch p.Ceilings[g] {
		case CeilingOff, CeilingHost, CeilingPMM:
		default:
			return fmt.Errorf("policy has no valid ceiling for %s", g)
		}
		_, err := ParseLongest(p.Longest[g])
		if err != nil {
			return fmt.Errorf("policy longest grant for %s: %w", g, err)
		}
	}
	if len(p.Ceilings) != len(Groups) || len(p.Longest) != len(Groups) {
		return errors.New("policy names unknown groups")
	}
	_, err := time.ParseDuration(p.DefaultLength)
	if err != nil {
		return fmt.Errorf("policy default length: %w", err)
	}
	for _, r := range p.PathRoots {
		err = ValidatePathRoot(r)
		if err != nil {
			return err
		}
	}
	return nil
}

// LongestLimit is a parsed longest grant: once only, permanent, or a duration.
type LongestLimit struct {
	Once      bool
	Permanent bool
	Duration  time.Duration
}

// ParseLongest parses a longest grant value.
func ParseLongest(s string) (LongestLimit, error) {
	switch s {
	case LongestOnce:
		return LongestLimit{Once: true}, nil
	case LongestPermanent:
		return LongestLimit{Permanent: true}, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return LongestLimit{}, errors.New("must be once, permanent or a duration such as 720h")
	}
	return LongestLimit{Duration: d}, nil
}

var forbiddenRoots = []string{
	"/", "/etc", "/usr", "/var", "/var/lib", "/var/log", "/boot", "/root", "/home", "/run", "/tmp",
	"/proc", "/sys", "/dev", "/opt", "/srv", "/mnt", "/media", "/bin", "/sbin", "/lib", "/lib64",
}

var forbiddenUnder = []string{
	"/usr/local/percona", "/var/lib/pmm-operations", "/etc/pmm-operations", "/etc/systemd", "/etc/sudoers.d",
	"/usr/libexec/pmm-operations", "/var/spool/pmm-operations", "/etc",
}

// ValidatePathRoot refuses a path root that would let MongoDB's folders reach system or PMM files.
func ValidatePathRoot(r string) error {
	if !filepath.IsAbs(r) || filepath.Clean(r) != r {
		return fmt.Errorf("path root %s must be an absolute, clean path", r)
	}
	if slices.Contains(forbiddenRoots, r) {
		return fmt.Errorf("path root %s is a system folder", r)
	}
	for _, f := range forbiddenUnder {
		if r == f || len(r) > len(f) && r[:len(f)+1] == f+"/" {
			return fmt.Errorf("path root %s lies under %s", r, f)
		}
	}
	return nil
}

// LoadPolicy reads the policy, refusing one that is not root-owned or not valid.
func LoadPolicy(paths Paths) (*Policy, string, error) {
	data, err := readSecure(paths.Policy, paths.RootUID, maxPolicyBytes, false)
	if err != nil {
		return nil, "", fmt.Errorf("no usable policy: %w", err)
	}
	var p Policy
	err = DecodeStrict(data, &p)
	if err != nil {
		return nil, "", fmt.Errorf("policy: %w", err)
	}
	err = p.Validate()
	if err != nil {
		return nil, "", err
	}
	return &p, sha256Hex(data), nil
}

// SavePolicy writes the policy atomically as root, readable by the service account's group.
func SavePolicy(paths Paths, p *Policy) error {
	err := p.Validate()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(paths.Policy, append(data, '\n'), modeGroup, paths.RootUID, p.GID)
}
