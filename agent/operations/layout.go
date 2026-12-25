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

// Package operations is the host side of Operations permissions: the root helper that runs
// named privileged actions for pmm-agent, and the host policy and grants that allow them.
package operations

import (
	"path/filepath"
	"time"
)

// Version is the helper's version, reported by check and recorded with every grant.
const Version = "0.1.0-prototype"

// Group names a set of privileged actions that a host admin grants as one.
type Group string

// The permission groups.
const (
	GroupService  Group = "mongodb-service"
	GroupConfig   Group = "mongodb-config"
	GroupPackages Group = "mongodb-packages"
	GroupRemove   Group = "mongodb-remove"
)

// Groups lists every group in display order.
var Groups = []Group{GroupService, GroupConfig, GroupPackages, GroupRemove}

// Presets expand to groups when a grant is made; the grant keeps the groups, so a preset
// that grows later never widens an existing grant.
var Presets = map[string][]Group{
	"install":   {GroupPackages, GroupConfig, GroupService},
	"manage":    {GroupConfig, GroupService},
	"upgrade":   {GroupPackages, GroupConfig, GroupService},
	"uninstall": {GroupService, GroupRemove},
	"all":       {GroupService, GroupConfig, GroupPackages, GroupRemove},
}

// Ceiling says who may grant a group.
type Ceiling string

// The ceilings.
const (
	CeilingOff  Ceiling = "off"
	CeilingHost Ceiling = "host"
	CeilingPMM  Ceiling = "pmm"
)

// Longest grant values besides a duration.
const (
	LongestOnce      = "once"
	LongestPermanent = "permanent"
)

var defaultLongest = map[Group]string{
	GroupService:  "720h",
	GroupConfig:   "720h",
	GroupPackages: "24h",
	GroupRemove:   LongestOnce,
}

// DefaultPathRoots are the distributions' own MongoDB folders.
var DefaultPathRoots = []string{"/var/lib/mongo", "/var/lib/mongodb", "/var/log/mongo", "/var/log/mongodb"}

const (
	maxPlanLength   = 24 * time.Hour
	maxEnvelope     = 64 << 10
	maxConfigBytes  = 64 << 10
	maxKeyFileBytes = 1024
	maxPolicyBytes  = 64 << 10
	maxGrantBytes   = 256 << 10
	maxPlanActions  = 64
	maxPlanUses     = 10
	outputTail      = 8 << 10
	mongodUnit      = "mongod.service"
	mongodUser      = "mongod"
	maxConfigDepth  = 6
	maxFolderDepth  = 64
	packageCommand  = 5 * time.Minute
	packageInstall  = 15 * time.Minute
	packageRemove   = 10 * time.Minute
	serviceCommand  = 3 * time.Minute
	repositorySetup = 5 * time.Minute
	verdictLines    = 3
	maxHostKeyBytes = 4096
	maxAnswerBytes  = 1 << 20
	maxJSONDepth    = 16
	randomIDBytes   = 8
	requestTimeout  = 20 * time.Minute
	dialTimeout     = 10 * time.Second
	commandPath     = "/usr/sbin:/usr/bin:/sbin:/bin"
)

// The modes of the files and folders the helper writes.
const (
	modePrivate  = 0o600
	modeGroup    = 0o640
	modeReadable = 0o644
	modeKeyFile  = 0o400
	modeFolder   = 0o750
)

// Paths holds every location the helper reads or writes; tests root them in a temporary folder.
type Paths struct {
	Root         string
	RootUID      int
	RootGID      int
	Helper       string
	Admin        string
	ConfDir      string
	Policy       string
	HostKey      string
	StateDir     string
	Grants       string
	Records      string
	Kept         string
	SpoolRoot    string
	Spool        string
	Requests     string
	Payloads     string
	AuditDir     string
	Audit        string
	Socket       string
	Lock         string
	CheckDir     string
	Sudoers      string
	SystemdDir   string
	MongodConfig string
	MongodKey    string
	Marker       string
}

// NewPaths returns the layout under root, which is empty on a real host.
func NewPaths(root string) Paths {
	at := func(p string) string { return filepath.Join(root, p) }
	if root == "" {
		at = func(p string) string { return p }
	}
	spool := at("/var/spool/pmm-operations/agent")
	return Paths{
		Root:         root,
		Helper:       at("/usr/libexec/pmm-operations/helper"),
		Admin:        at("/usr/sbin/pmm-operations"),
		ConfDir:      at("/etc/pmm-operations"),
		Policy:       at("/etc/pmm-operations/policy.json"),
		HostKey:      at("/etc/pmm-operations/host.key"),
		StateDir:     at("/var/lib/pmm-operations"),
		Grants:       at("/var/lib/pmm-operations/grants"),
		Records:      at("/var/lib/pmm-operations/records.json"),
		Kept:         at("/var/lib/pmm-operations/kept"),
		SpoolRoot:    at("/var/spool/pmm-operations"),
		Spool:        spool,
		Requests:     filepath.Join(spool, "requests"),
		Payloads:     filepath.Join(spool, "payloads"),
		AuditDir:     at("/var/log/pmm-operations"),
		Audit:        at("/var/log/pmm-operations/audit.log"),
		Socket:       at("/run/pmm-operations.sock"),
		Lock:         at("/run/pmm-operations.lock"),
		CheckDir:     at("/run/pmm-operations-check"),
		Sudoers:      at("/etc/sudoers.d/pmm-operations"),
		SystemdDir:   at("/etc/systemd/system"),
		MongodConfig: at("/etc/mongod.conf"),
		MongodKey:    at("/etc/mongod.key"),
		Marker:       at("/etc/mongod.om-bootstrap"),
	}
}

// DefaultPaths is the layout on a real host.
var DefaultPaths = NewPaths("")
