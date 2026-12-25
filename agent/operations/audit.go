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
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// AuditRecord is one line of the host's audit file; it never holds a secret.
type AuditRecord struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	Caller   string    `json:"caller,omitempty"`
	Frontend string    `json:"frontend,omitempty"`
	// PMMUser is the PMM user PMM says asked for a drop; the caller vouches for it, the helper cannot check it.
	PMMUser     string            `json:"pmm_user,omitempty"`
	Action      string            `json:"action,omitempty"`
	Group       Group             `json:"group,omitempty"`
	OperationID string            `json:"operation_id,omitempty"`
	GrantID     string            `json:"grant_id,omitempty"`
	Values      map[string]string `json:"values,omitempty"`
	Result      string            `json:"result"`
	Detail      string            `json:"detail,omitempty"`
}

// Audit appends rec to the audit file and to standard error, which the executor's unit sends to
// the journal; an error means the record was not kept and the caller must not act.
func Audit(paths Paths, rec AuditRecord) error {
	if rec.Time.IsZero() {
		rec.Time = time.Now().UTC()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	fd, err := unix.Open(paths.Audit, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, modePrivate)
	if err != nil {
		return fmt.Errorf("audit file: %w", err)
	}
	f := os.NewFile(uintptr(fd), paths.Audit)
	defer f.Close() //nolint:errcheck
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil {
		return err
	}
	if int(st.Uid) != paths.RootUID || st.Mode&0o077 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("audit file %s is not a root-only regular file", paths.Audit)
	}
	_, err = f.Write(line)
	if err != nil {
		return fmt.Errorf("audit file: %w", err)
	}
	err = f.Sync()
	if err != nil {
		return fmt.Errorf("audit file: %w", err)
	}
	_, _ = os.Stderr.Write(append([]byte("pmm-operations audit: "), line...))
	return nil
}
