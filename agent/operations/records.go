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
	"os"
	"slices"
	"time"
)

// FileRecord says whether the helper created a file or replaced one, keeping the original.
type FileRecord struct {
	Created     bool      `json:"created"`
	Kept        string    `json:"kept,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	Time        time.Time `json:"time"`
}

// DirRecord is a folder the helper created.
type DirRecord struct {
	Created

	OperationID string    `json:"operation_id,omitempty"`
	Time        time.Time `json:"time"`
}

// Records is what the helper changed on this host, so removal touches only that.
type Records struct {
	Packages          []string              `json:"packages,omitempty"`
	PackagesOperation string                `json:"packages_operation,omitempty"`
	Files             map[string]FileRecord `json:"files,omitempty"`
	Dirs              []DirRecord           `json:"dirs,omitempty"`
}

// addDir records a folder, replacing an older record of the same path.
func (r *Records) addDir(d DirRecord) {
	r.Dirs = slices.DeleteFunc(r.Dirs, func(old DirRecord) bool { return old.Path == d.Path })
	r.Dirs = append(r.Dirs, d)
}

// LoadRecords reads the records; a missing file means nothing was changed yet.
func LoadRecords(paths Paths) (*Records, error) {
	r := &Records{Files: make(map[string]FileRecord)}
	data, err := readSecure(paths.Records, paths.RootUID, maxGrantBytes, true)
	if errors.Is(err, os.ErrNotExist) || (err != nil && !pathExists(paths.Records)) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	err = DecodeStrict(data, r)
	if err != nil {
		return nil, err
	}
	if r.Files == nil {
		r.Files = make(map[string]FileRecord)
	}
	return r, nil
}

// SaveRecords writes the records as a root-only file.
func SaveRecords(paths Paths, r *Records) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(paths.Records, append(data, '\n'), modePrivate, paths.RootUID, paths.RootGID)
}
