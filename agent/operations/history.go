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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// HistoryTail is how much of the audit file's end the history reads.
	historyTail = 256 << 10
	// HistoryLength is how many entries check reports, newest first.
	historyLength = 20
	ownRollback   = "own-rollback:"
)

// HistoryEntry is one audit event for PMM's Permissions page, or several of the same kind folded into one.
type HistoryEntry struct {
	Time        time.Time `json:"time"`
	Event       string    `json:"event"`
	By          string    `json:"by,omitempty"`
	GrantID     string    `json:"grant_id,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	Action      string    `json:"action,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	// Count is how many actions or refusals the entry folds; Failed is how many of those did not succeed.
	Count  int `json:"count,omitempty"`
	Failed int `json:"failed,omitempty"`
	// Kept is how many removals left a folder the helper did not create; they are not in Failed.
	Kept int `json:"kept,omitempty"`
}

// History summarises the end of the audit file, newest first.
func History(paths Paths) ([]HistoryEntry, error) {
	data, err := auditTail(paths)
	if err != nil {
		return nil, err
	}
	var records []AuditRecord
	for line := range bytes.Lines(data) {
		var r AuditRecord
		if json.Unmarshal(line, &r) == nil && r.Event != "" {
			records = append(records, r)
		}
	}
	return foldHistory(records), nil
}

func auditTail(paths Paths) ([]byte, error) {
	fd, err := unix.Open(paths.Audit, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("audit file: %w", err)
	}
	f := os.NewFile(uintptr(fd), paths.Audit)
	defer f.Close() //nolint:errcheck
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := max(st.Size()-historyTail, 0)
	data, err := io.ReadAll(io.NewSectionReader(f, start, historyTail))
	if err != nil {
		return nil, err
	}
	if start > 0 {
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	return data, nil
}

// foldHistory keeps the newest entries; one grant's uses, and repeats of one refusal, fold into their newest.
func foldHistory(records []AuditRecord) []HistoryEntry {
	entries := []HistoryEntry{}
	index := make(map[string]int)
	for _, r := range slices.Backward(records) {
		entry, ok := historyEntry(r)
		if !ok {
			continue
		}
		if entry.Count == 0 {
			if len(entries) < historyLength {
				entries = append(entries, entry)
			}
			continue
		}
		key := strings.Join([]string{entry.Event, entry.GrantID, entry.OperationID, entry.Action, entry.Detail}, "\x00")
		if i, seen := index[key]; seen {
			entries[i].Count += entry.Count
			entries[i].Failed += entry.Failed
			entries[i].Kept += entry.Kept
			continue
		}
		if len(entries) < historyLength {
			index[key] = len(entries)
			entries = append(entries, entry)
		}
	}
	return entries
}

func historyEntry(r AuditRecord) (HistoryEntry, bool) {
	entry := HistoryEntry{
		Time: r.Time, Event: r.Event, By: r.Caller, OperationID: r.OperationID,
		GrantID: strings.TrimPrefix(r.GrantID, ownRollback),
	}
	switch r.Event {
	case "start":
		return entry, false
	case "done":
		entry.Event, entry.Count = "use", 1
		switch r.Result {
		case "ok":
		case resultKept:
			entry.Kept = 1
		default:
			entry.Failed = 1
		}
	case "refused":
		entry.Count, entry.Action, entry.Detail = 1, r.Action, Sanitize(r.Detail)
	case "drop":
		if r.PMMUser != "" {
			entry.By = r.PMMUser
		}
	default:
		entry.Detail = valueList(r.Values)
	}
	return entry, true
}

func valueList(values map[string]string) string {
	parts := make([]string, 0, len(values))
	for _, k := range sortedKeys(values) {
		parts = append(parts, k+"="+values[k])
	}
	return Sanitize(strings.Join(parts, " "))
}
