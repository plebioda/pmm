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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ActionDef is one named privileged action and the checks it makes.
type ActionDef struct {
	Group    Group
	Args     []string
	Describe string
	Why      string
	run      func(x *actionCtx, args map[string]string) (*Receipt, error)
	// checkArgs refuses values the host's policy rules out; an absent value passes, since a plan may leave it open.
	checkArgs func(p *Policy, args map[string]string) error
	createdBy func(p Paths, rec *Records, args map[string]string) string
}

// Actions is every action the helper performs, by name.
var Actions map[string]*ActionDef

const keyFileInConfig = "/etc/mongod.key"

var (
	sha256Pattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	versionPattern  = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~-]{0,63}$`)
	keyFilePattern  = regexp.MustCompile(`^[A-Za-z0-9+/=\s]+$`)
	releaseLines    = []string{"psmdb-60", "psmdb-70", "psmdb-80"}
	psmdbPackageRE  = regexp.MustCompile(`^percona-(server-mongodb(-[a-z0-9-]+)?|mongodb-mongosh)$`)
	aptInstLine     = regexp.MustCompile(`^Inst (\S+)( \[[^\]]+\])?`)
	aptRemoveLine   = regexp.MustCompile(`^(Remv|Purg) (\S+)`)
	perconaDebURL   = "https://repo.percona.com/apt/percona-release_latest.generic_all.deb"
	perconaRpmURL   = "https://repo.percona.com/yum/percona-release-latest.noarch.rpm"
	inactiveService = []string{"inactive", "failed", "unknown"}
)

func init() {
	Actions = map[string]*ActionDef{
		"service.start":   serviceDef("start", "Start mongod."),
		"service.stop":    serviceDef("stop", "Stop mongod."),
		"service.restart": serviceDef("restart", "Restart mongod so it reads its config."),
		"service.enable":  serviceDef("enable", "Start mongod when the host boots."),
		"service.disable": serviceDef("disable", "Stop starting mongod when the host boots."),
		"packages.release_line": {
			Group: GroupPackages, Args: []string{"line"},
			Describe: "Enable one Percona Server for MongoDB release line from Percona's repository.",
			Why:      "repository configuration is root-owned",
			run:      releaseLine, checkArgs: checkReleaseLine,
		},
		"packages.install": {
			Group: GroupPackages, Args: []string{"version"},
			Describe: "Install Percona Server for MongoDB, after a dry run that must remove nothing and upgrade nothing else.",
			Why:      "the package manager runs as root",
			run:      installPackages, checkArgs: checkVersion,
		},
		"config.write": {
			Group: GroupConfig, Args: []string{"sha256"},
			Describe: "Write /etc/mongod.conf from an allowlisted config that mongod reads the same way, root:mongod 0644.",
			Why:      "the config decides what mongod listens on and who it trusts",
			run:      writeConfig,
		},
		"keyfile.write": {
			Group: GroupConfig, Args: []string{"sha256"},
			Describe: "Write /etc/mongod.key, mongod:mongod 0400; replacing one needs a once grant.",
			Why:      "the keyFile is the replica set's shared secret",
			run:      writeKeyFile,
		},
		"dirs.create": {
			Group: GroupConfig, Args: []string{"path"},
			Describe: "Create a data or log folder under the host's path roots, owned by mongod.",
			Why:      "the folders lie in root-owned parents",
			run:      createDataDir, checkArgs: checkDirPath,
		},
		"marker.set": {
			Group: GroupConfig, Args: []string{"run_id"},
			Describe: "Mark the host as installed by one Operations run, so its rollback removes only its own work.",
			Why:      "the marker lives in /etc",
			run:      setMarker,
		},
		"remove.config":  removeFileDef("config", func(p Paths) string { return p.MongodConfig }),
		"remove.keyfile": removeFileDef("keyFile", func(p Paths) string { return p.MongodKey }),
		"remove.marker":  removeFileDef("install marker", func(p Paths) string { return p.Marker }),
		"remove.packages": {
			Group: GroupRemove, Describe: "Remove the PSMDB packages the helper installed; packages that were there before stay.",
			Why: "the package manager runs as root", run: removePackages,
			createdBy: func(_ Paths, rec *Records, _ map[string]string) string { return rec.PackagesOperation },
		},
		"remove.data": {
			Group: GroupRemove, Args: []string{"path"},
			Describe: "Delete a folder the helper created, while mongod is stopped, never following links or leaving its file system.",
			Why:      "the folder belongs to mongod in a root-owned parent",
			run:      removeDataDir,
			createdBy: func(_ Paths, rec *Records, args map[string]string) string {
				for _, d := range rec.Dirs {
					if d.Path == args["path"] {
						return d.OperationID
					}
				}
				return ""
			},
		},
	}
}

func serviceDef(verb, describe string) *ActionDef {
	return &ActionDef{
		Group: GroupService, Describe: describe, Why: "systemd units are root's to control",
		run: func(x *actionCtx, _ map[string]string) (*Receipt, error) {
			out, err := x.runCmd(serviceCommand, "systemctl", verb, mongodUnit)
			return &Receipt{Output: out}, err
		},
	}
}

func packageFamily() string {
	switch {
	case pathExists("/usr/bin/apt-get"):
		return "deb"
	case pathExists("/usr/bin/dnf"):
		return "rpm"
	default:
		return ""
	}
}

func checkReleaseLine(_ *Policy, args map[string]string) error {
	line, ok := args["line"]
	if ok && !slices.Contains(releaseLines, line) {
		return refuse("release line %s is not one of %s", Sanitize(line), strings.Join(releaseLines, " "))
	}
	return nil
}

func checkVersion(_ *Policy, args map[string]string) error {
	version := args["version"]
	if version != "" && !versionPattern.MatchString(version) {
		return refuse("version is malformed")
	}
	return nil
}

func checkDirPath(p *Policy, args map[string]string) error {
	path, ok := args["path"]
	if ok && underRoot(path, p.PathRoots) == "" {
		return refuse("%s is outside the host's path roots %s; a host admin can add one: pmm-operations paths add <root>",
			Sanitize(path), strings.Join(p.PathRoots, " "))
	}
	return nil
}

func releaseLine(x *actionCtx, args map[string]string) (*Receipt, error) {
	line, ok := args["line"]
	if !ok {
		return nil, refuse("release line must be one of %s", strings.Join(releaseLines, " "))
	}
	err := checkReleaseLine(x.policy, args)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	if !pathExists("/usr/bin/percona-release") {
		switch packageFamily() {
		case "deb":
			deb := filepath.Join(x.paths().StateDir, "percona-release-"+randomID()+".deb")
			o, err := x.runCmd(packageCommand, "curl", "-fsSL", "--proto", "=https", "-o", deb, perconaDebURL)
			out.WriteString(o)
			if err != nil {
				return &Receipt{Output: out.String()}, err
			}
			o, err = x.runCmd(packageCommand, "dpkg", "-i", deb)
			_ = os.Remove(deb)
			out.WriteString(o)
			if err != nil {
				return &Receipt{Output: out.String()}, err
			}
		case "rpm":
			o, err := x.runCmd(packageCommand, "dnf", "install", "-y", perconaRpmURL)
			out.WriteString(o)
			if err != nil {
				return &Receipt{Output: out.String()}, err
			}
		default:
			return nil, errors.New("no apt-get or dnf on this host")
		}
	}
	o, err := x.runCmd(repositorySetup, "percona-release", "setup", "-y", line)
	out.WriteString(o)
	return &Receipt{Output: out.String(), Values: map[string]string{"line": line}}, err
}

func installedPSMDB(x *actionCtx, family string) []string {
	var names []string
	switch family {
	case "deb":
		out, _ := x.runCmd(time.Minute, "dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n")
		for l := range strings.SplitSeq(out, "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && strings.HasPrefix(f[1], "ii") && psmdbPackageRE.MatchString(f[0]) {
				names = append(names, f[0])
			}
		}
	case "rpm":
		out, _ := x.runCmd(time.Minute, "rpm", "-qa", "--qf", "%{NAME}\n")
		for n := range strings.SplitSeq(out, "\n") {
			if psmdbPackageRE.MatchString(n) {
				names = append(names, n)
			}
		}
	}
	return names
}

func installPackages(x *actionCtx, args map[string]string) (*Receipt, error) {
	version := args["version"]
	err := checkVersion(x.policy, args)
	if err != nil {
		return nil, err
	}
	family := packageFamily()
	before := installedPSMDB(x, family)
	spec := "percona-server-mongodb"
	var out strings.Builder
	switch family {
	case "deb":
		if version != "" {
			spec += "=" + version
		}
		dry, err := x.runCmd(packageCommand, "apt-get", "-s", "install", "--no-install-recommends", spec)
		if err != nil {
			return &Receipt{Output: dry}, err
		}
		for l := range strings.SplitSeq(dry, "\n") {
			if m := aptRemoveLine.FindStringSubmatch(l); m != nil {
				return &Receipt{Output: dry}, refuse("the install would remove %s; refused", m[2])
			}
			if m := aptInstLine.FindStringSubmatch(l); m != nil && m[2] != "" && !psmdbPackageRE.MatchString(m[1]) {
				return &Receipt{Output: dry}, refuse("the install would upgrade %s, which is not part of PSMDB; refused", m[1])
			}
		}
		o, err := x.runCmd(packageInstall, "apt-get", "install", "-y", "--no-install-recommends",
			"-o", "Dpkg::Options::=--force-confold", spec)
		out.WriteString(o)
		if err != nil {
			return &Receipt{Output: out.String()}, err
		}
	case "rpm":
		if version != "" {
			spec += "-" + version
		}
		o, err := x.runCmd(packageInstall, "dnf", "install", "-y", "--setopt=install_weak_deps=False", spec)
		out.WriteString(o)
		if err != nil {
			return &Receipt{Output: out.String()}, err
		}
	default:
		return nil, errors.New("no apt-get or dnf on this host")
	}
	for _, n := range installedPSMDB(x, family) {
		if !slices.Contains(before, n) && !slices.Contains(x.rec.Packages, n) {
			x.rec.Packages = append(x.rec.Packages, n)
		}
	}
	if len(x.rec.Packages) > 0 && x.rec.PackagesOperation == "" {
		x.rec.PackagesOperation = x.req.OperationID
	}
	x.recordsChanged = true
	return &Receipt{Output: out.String(), Values: map[string]string{"installed": strings.Join(x.rec.Packages, " ")}}, nil
}

func readPayload(x *actionCtx, sum string, limit int64) ([]byte, error) {
	if !sha256Pattern.MatchString(sum) {
		return nil, refuse("sha256 must be 64 lowercase hex digits")
	}
	data, err := readSecure(filepath.Join(x.paths().Payloads, sum), x.policy.UID, limit, true)
	if err != nil {
		return nil, refuse("payload: %s", err)
	}
	if sha256Hex(data) != sum {
		return nil, refuse("payload does not match its sha256")
	}
	return data, nil
}

func dirEmpty(root, path string) bool {
	if path == "" {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(root, path))
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	return err == nil && len(entries) == 0
}

// keepOriginal records a file before the helper first changes it, keeping a copy of one it did not create.
func keepOriginal(x *actionCtx, path string) error {
	if _, ok := x.rec.Files[path]; ok {
		return nil
	}
	r := FileRecord{OperationID: x.req.OperationID, Time: x.now()}
	if !pathExists(path) {
		r.Created = true
	} else {
		data, err := os.ReadFile(path) //nolint:gosec
		if err != nil {
			return err
		}
		r.Kept = filepath.Join(x.paths().Kept, filepath.Base(path)+"-"+randomID())
		err = writeAtomic(r.Kept, data, modePrivate, x.paths().RootUID, x.paths().RootGID)
		if err != nil {
			return err
		}
	}
	x.rec.Files[path] = r
	x.recordsChanged = true
	return nil
}

func writeConfig(x *actionCtx, args map[string]string) (*Receipt, error) {
	p := x.paths()
	payload, err := readPayload(x, args["sha256"], maxConfigBytes)
	if err != nil {
		return nil, err
	}
	cfg, err := parseConfig(payload)
	if err != nil {
		return nil, refuse("%s", err)
	}
	err = checkConfigValues(cfg, x.policy.PathRoots, keyFileInConfig)
	if err != nil {
		return nil, refuse("%s", err)
	}
	unit, _ := x.runCmd(time.Minute, "systemctl", "show", "-p", "ExecStart", "--value", mongodUnit)
	if strings.Contains(unit, "configExpand") {
		return nil, refuse("mongod's unit passes --configExpand, which lets a config run commands")
	}
	current := map[string]string{}
	exists := pathExists(p.MongodConfig)
	if exists {
		data, err := os.ReadFile(p.MongodConfig)
		if err != nil {
			return nil, err
		}
		current, err = parseConfigLenient(data)
		if err != nil {
			return nil, refuse("the current config cannot be compared: %s", err)
		}
	}
	changed, tightening := securityChange(current, cfg, keyFileInConfig)
	fresh := (x.req.OperationID != "" && x.rec.PackagesOperation == x.req.OperationID) ||
		((!exists || dirEmpty(p.Root, current["storage.dbPath"])) && dirEmpty(p.Root, cfg["storage.dbPath"]))
	if exists && len(changed) > 0 && !tightening && !fresh && !x.viaOnce {
		return nil, refuse("changing %s on an existing database needs a once grant bound to the operation's plan", strings.Join(changed, ", "))
	}
	_, gid, err := x.e.mongodAccount()
	if err != nil {
		return nil, err
	}
	canonical, err := x.canonicalConfig(payload, gid)
	if err != nil {
		return nil, err
	}
	canonicalCfg, err := parseConfigLenient(canonical)
	if err != nil {
		return nil, refuse("mongod's canonical output: %s", err)
	}
	delete(canonicalCfg, "outputConfig")
	delete(canonicalCfg, "config")
	for _, k := range sortedKeys(cfg, canonicalCfg) {
		if cfg[k] != canonicalCfg[k] {
			return nil, refuse("mongod reads %s differently from the helper (%q, not %q)", Sanitize(k), Sanitize(canonicalCfg[k]), Sanitize(cfg[k]))
		}
	}
	before := fileSHA256(p.MongodConfig)
	err = keepOriginal(x, p.MongodConfig)
	if err != nil {
		return nil, err
	}
	// Readable by all, as the package ships it: the allowlist admits no secret, and a non-root agent's scan digests it.
	err = writeAtomic(p.MongodConfig, payload, modeReadable, p.RootUID, gid)
	if err != nil {
		return nil, err
	}
	values := map[string]string{"sha256": args["sha256"], "security_changes": strings.Join(changed, ",")}
	return &Receipt{Values: values, Files: []FileChange{{Path: p.MongodConfig, Before: before, After: sha256Hex(payload)}}}, nil
}

func sortedKeys(maps ...map[string]string) []string {
	var keys []string
	for _, m := range maps {
		for k := range m {
			if !slices.Contains(keys, k) {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

// canonicalConfig runs mongod as mongod on the payload and returns how mongod reads it.
func (x *actionCtx) canonicalConfig(payload []byte, gid int) ([]byte, error) {
	p := x.paths()
	err := os.MkdirAll(p.CheckDir, modeFolder)
	if err != nil {
		return nil, err
	}
	err = os.Chown(p.CheckDir, p.RootUID, gid)
	if err != nil {
		return nil, err
	}
	err = os.Chmod(p.CheckDir, modeFolder)
	if err != nil {
		return nil, err
	}
	tmp := filepath.Join(p.CheckDir, "mongod-"+randomID()+".conf")
	err = writeAtomic(tmp, payload, modeGroup, p.RootUID, gid)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp) //nolint:errcheck
	out, err := x.runCmd(time.Minute, "runuser", "-u", mongodUser, "--", "mongod", "--config", tmp, "--outputConfig")
	if err != nil {
		return nil, refuse("mongod rejects the config: %s", Sanitize(lastLines(out, verdictLines)))
	}
	return []byte(out), nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func writeKeyFile(x *actionCtx, args map[string]string) (*Receipt, error) {
	p := x.paths()
	payload, err := readPayload(x, args["sha256"], maxKeyFileBytes)
	if err != nil {
		return nil, err
	}
	if !keyFilePattern.Match(payload) || len(strings.Join(strings.Fields(string(payload)), "")) < 6 {
		return nil, refuse("a keyFile holds 6 to 1024 base64 characters")
	}
	if pathExists(p.MongodKey) {
		r, ok := x.rec.Files[p.MongodKey]
		ownRetry := ok && r.Created && r.OperationID != "" && r.OperationID == x.req.OperationID
		if !ownRetry && !x.viaOnce {
			return nil, refuse("replacing an existing keyFile needs a once grant bound to the operation's plan")
		}
	}
	uid, gid, err := x.e.mongodAccount()
	if err != nil {
		return nil, err
	}
	before := fileSHA256(p.MongodKey)
	err = keepOriginal(x, p.MongodKey)
	if err != nil {
		return nil, err
	}
	err = writeAtomic(p.MongodKey, payload, modeKeyFile, uid, gid)
	if err != nil {
		return nil, err
	}
	changed := "unchanged"
	if before != sha256Hex(payload) {
		changed = "written"
	}
	return &Receipt{Values: map[string]string{"keyfile": changed}, Files: []FileChange{{Path: p.MongodKey, Before: hashLabel(before), After: "set"}}}, nil
}

func hashLabel(h string) string {
	if h == "" {
		return ""
	}
	return "set"
}

func createDataDir(x *actionCtx, args map[string]string) (*Receipt, error) {
	path, ok := args["path"]
	if !ok {
		return nil, refuse("a folder needs a path")
	}
	err := checkDirPath(x.policy, args)
	if err != nil {
		return nil, err
	}
	root := underRoot(path, x.policy.PathRoots)
	uid, gid, err := x.e.mongodAccount()
	if err != nil {
		return nil, err
	}
	created, err := createDirs(x.paths().Root, path, root, x.paths().RootUID, uid, gid)
	for _, c := range created {
		c.Path = strings.TrimPrefix(c.Path, x.paths().Root)
		x.rec.addDir(DirRecord{Created: c, OperationID: x.req.OperationID, Time: x.now()})
		x.recordsChanged = true
	}
	if err != nil {
		return nil, refuse("%s", err)
	}
	if len(created) == 0 {
		err = takeOverPackageDir(x, path, uid)
		if err != nil {
			return nil, err
		}
	}
	return &Receipt{Values: map[string]string{"path": path, "created": strconv.Itoa(len(created))}}, nil
}

// takeOverPackageDir records an empty folder that came with the packages this operation installed, since whatever
// lands in it belongs to the install.
func takeOverPackageDir(x *actionCtx, path string, uid int) error {
	if x.req.OperationID == "" || x.rec.PackagesOperation != x.req.OperationID {
		return nil
	}
	if slices.ContainsFunc(x.rec.Dirs, func(d DirRecord) bool { return d.Path == path }) {
		return nil
	}
	c, err := adoptableDir(x.paths().Root, path, x.policy.PathRoots, uid)
	if err != nil {
		// The folder is usable but not mongod's, so it stays the package's.
		return nil //nolint:nilerr
	}
	entries, err := os.ReadDir(filepath.Join(x.paths().Root, path))
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		x.rec.addDir(DirRecord{Created: *c, OperationID: x.req.OperationID, Time: x.now()})
		x.recordsChanged = true
	}
	return nil
}

func setMarker(x *actionCtx, args map[string]string) (*Receipt, error) {
	run := args["run_id"]
	if !idPattern.MatchString(run) {
		return nil, refuse("run id is malformed")
	}
	p := x.paths()
	err := keepOriginal(x, p.Marker)
	if err != nil {
		return nil, err
	}
	err = writeAtomic(p.Marker, []byte(run+"\n"), modeReadable, p.RootUID, p.RootGID)
	if err != nil {
		return nil, err
	}
	return &Receipt{Values: map[string]string{"run_id": run}}, nil
}

func removeFileDef(what string, path func(Paths) string) *ActionDef {
	return &ActionDef{
		Group:    GroupRemove,
		Describe: fmt.Sprintf("Remove the %s the helper created, or restore the original it replaced.", what),
		Why:      "the file lives in /etc",
		run: func(x *actionCtx, _ map[string]string) (*Receipt, error) {
			return removeFile(x, path(x.paths()))
		},
		createdBy: func(p Paths, rec *Records, _ map[string]string) string {
			return rec.Files[path(p)].OperationID
		},
	}
}

func removeFile(x *actionCtx, path string) (*Receipt, error) {
	r, ok := x.rec.Files[path]
	if !ok {
		if !pathExists(path) {
			return &Receipt{Values: map[string]string{"removed": "nothing"}}, nil
		}
		return nil, refuse("%s was not written by the helper, so it is left alone", path)
	}
	before := fileSHA256(path)
	if r.Created {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		data, err := readSecure(r.Kept, x.paths().RootUID, maxConfigBytes, true)
		if err != nil {
			return nil, err
		}
		err = writeAtomic(path, data, modeReadable, x.paths().RootUID, x.paths().RootGID)
		if err != nil {
			return nil, err
		}
		_ = os.Remove(r.Kept)
	}
	delete(x.rec.Files, path)
	x.recordsChanged = true
	result := "removed"
	if !r.Created {
		result = "restored"
	}
	return &Receipt{Values: map[string]string{"result": result}, Files: []FileChange{{Path: path, Before: hashLabel(before), After: fileSHA256(path)}}}, nil
}

func removePackages(x *actionCtx, _ map[string]string) (*Receipt, error) {
	if len(x.rec.Packages) == 0 {
		return &Receipt{Values: map[string]string{"removed": ""}}, nil
	}
	var out string
	var err error
	switch packageFamily() {
	case "deb":
		out, err = x.runCmd(packageRemove, "apt-get", append([]string{"remove", "-y", "--purge"}, x.rec.Packages...)...)
	case "rpm":
		out, err = x.runCmd(packageRemove, "dnf", append([]string{"remove", "-y"}, x.rec.Packages...)...)
	default:
		err = errors.New("no apt-get or dnf on this host")
	}
	if err != nil {
		return &Receipt{Output: out}, err
	}
	removed := strings.Join(x.rec.Packages, " ")
	x.rec.Packages, x.rec.PackagesOperation = nil, ""
	x.recordsChanged = true
	return &Receipt{Output: out, Values: map[string]string{"removed": removed}}, nil
}

func removeDataDir(x *actionCtx, args map[string]string) (*Receipt, error) {
	path := args["path"]
	idx := slices.IndexFunc(x.rec.Dirs, func(d DirRecord) bool { return d.Path == path })
	if idx < 0 {
		if underRoot(path, x.policy.PathRoots) != "" && !pathExists(filepath.Join(x.paths().Root, path)) {
			return &Receipt{Values: map[string]string{"path": path, "removed": "nothing"}}, nil
		}
		return nil, refusal{msg: Sanitize(path) + " was not created by the helper, so it is left alone", kept: true}
	}
	state, _ := x.runCmd(time.Minute, "systemctl", "is-active", mongodUnit)
	if !slices.Contains(inactiveService, strings.TrimSpace(state)) {
		return nil, refuse("mongod is %s; data is removed only while it is stopped", strings.TrimSpace(state))
	}
	c := x.rec.Dirs[idx].Created
	c.Path = filepath.Join(x.paths().Root, c.Path)
	err := removeTree(c)
	if err != nil {
		return nil, refuse("%s", err)
	}
	x.rec.Dirs = slices.Delete(x.rec.Dirs, idx, idx+1)
	x.recordsChanged = true
	return &Receipt{Values: map[string]string{"path": path}}, nil
}
