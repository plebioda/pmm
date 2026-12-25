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
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Adoption is what an install made without the helper left on this host, for a host admin to hand over.
type Adoption struct {
	RunID    string
	Files    []string
	Packages []string
	Dirs     []Created
	// Skipped says what stays with the host admin and why.
	Skipped []string
}

// FindAdoption lists the install the marker names that the helper's records do not hold; it changes nothing.
func (e *Engine) FindAdoption(ctx context.Context, p *Policy, rec *Records) (*Adoption, error) {
	if _, ok := rec.Files[e.Paths.Marker]; ok {
		return nil, errors.New("the helper already has this install in its records")
	}
	marker, err := readSecure(e.Paths.Marker, e.Paths.RootUID, maxKeyFileBytes, false)
	if err != nil {
		return nil, fmt.Errorf("no Operations install marker on this host: %w", err)
	}
	a := &Adoption{RunID: strings.TrimSpace(string(marker))}
	if !idPattern.MatchString(a.RunID) {
		return nil, errors.New("the install marker is malformed")
	}
	data, err := readSecure(e.Paths.MongodConfig, e.Paths.RootUID, maxConfigBytes, false)
	if err != nil {
		return nil, fmt.Errorf("the config names the folders to hand over: %w", err)
	}
	cfg, err := parseConfigLenient(data)
	if err != nil {
		return nil, err
	}
	for _, f := range []string{e.Paths.MongodConfig, e.Paths.MongodKey, e.Paths.Marker} {
		if _, ok := rec.Files[f]; !ok && pathExists(f) {
			a.Files = append(a.Files, f)
		}
	}
	x := &actionCtx{e: e, ctx: ctx, policy: p, rec: rec}
	for _, name := range installedPSMDB(x, packageFamily()) {
		if !slices.Contains(rec.Packages, name) {
			a.Packages = append(a.Packages, name)
		}
	}
	uid, _, err := e.mongodAccount()
	if err != nil {
		return nil, err
	}
	folders := []string{cfg["storage.dbPath"]}
	if log := cfg["systemLog.path"]; log != "" {
		folders = append(folders, filepath.Dir(log))
	}
	for _, folder := range folders {
		if folder == "" {
			continue
		}
		c, err := adoptableDir(e.Paths.Root, folder, p.PathRoots, uid)
		if err != nil {
			a.Skipped = append(a.Skipped, err.Error())
			continue
		}
		a.Dirs = append(a.Dirs, *c)
	}
	return a, nil
}

// adoptableDir returns path's identity when it lies under a path root, holds no links and belongs to mongod.
func adoptableDir(base, path string, roots []string, uid int) (*Created, error) {
	if underRoot(path, roots) == "" {
		return nil, fmt.Errorf("%s is outside the path roots; add one first: pmm-operations paths add <root>", Sanitize(path))
	}
	fd, err := openDirNoLinks(base, path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Sanitize(path), err)
	}
	defer unix.Close(fd) //nolint:errcheck
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Sanitize(path), err)
	}
	if int(st.Uid) != uid {
		return nil, fmt.Errorf("%s does not belong to %s", Sanitize(path), mongodUser)
	}
	return &Created{Path: path, Dev: st.Dev, Ino: st.Ino}, nil
}

// Apply records the install as the helper's own, so a teardown may remove it.
func (a *Adoption) Apply(rec *Records, now time.Time) {
	for _, f := range a.Files {
		rec.Files[f] = FileRecord{Created: true, Time: now}
	}
	rec.Packages = append(rec.Packages, a.Packages...)
	for _, c := range a.Dirs {
		rec.addDir(DirRecord{Created: c, Time: now})
	}
}
