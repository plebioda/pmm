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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func randomID() string {
	b := make([]byte, randomIDBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// checkRootOwned refuses a path that is a link, not owned by rootUID, or writable by group or others.
func checkRootOwned(path string, rootUID int) error {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%s is a symbolic link", path)
	}
	if int(st.Uid) != rootUID {
		return fmt.Errorf("%s is not owned by root", path)
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others", path)
	}
	return nil
}

// CheckTrustedChain refuses a file if it, or any folder above it, could be changed by anyone but root.
func CheckTrustedChain(path string, rootUID int) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for p := abs; ; p = filepath.Dir(p) {
		err = checkRootOwned(p, rootUID)
		if err != nil {
			return err
		}
		if p == "/" || p == filepath.Dir(p) {
			return nil
		}
	}
}

// readSecure reads a regular file owned by uid with one link and at most limit bytes, without following links.
func readSecure(path string, uid int, limit int64, private bool) ([]byte, error) {
	var st unix.Stat_t
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() //nolint:errcheck
	err = unix.Fstat(fd, &st)
	if err != nil {
		return nil, err
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, fmt.Errorf("%s is not a regular file", path)
	case int(st.Uid) != uid:
		return nil, fmt.Errorf("%s has the wrong owner", path)
	case st.Nlink != 1:
		return nil, fmt.Errorf("%s has more than one link", path)
	case private && st.Mode&0o077 != 0:
		return nil, fmt.Errorf("%s is accessible to group or others", path)
	case !private && st.Mode&0o022 != 0:
		return nil, fmt.Errorf("%s is writable by group or others", path)
	case st.Size > limit:
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// writeAtomic replaces path with data through a new file in the same folder and a rename.
func writeAtomic(path string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".pmm-operations-"+randomID())
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, modePrivate)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	f := os.NewFile(uintptr(fd), tmp)
	cleanup := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_, err = f.Write(data)
	if err != nil {
		return cleanup(err)
	}
	if uid >= 0 {
		err = f.Chown(uid, gid)
		if err != nil {
			return cleanup(err)
		}
	}
	err = f.Chmod(mode)
	if err != nil {
		return cleanup(err)
	}
	err = f.Sync()
	if err != nil {
		return cleanup(err)
	}
	err = f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	err = os.Rename(tmp, path)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck
	return d.Sync()
}

func fileSHA256(path string) string {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return ""
	}
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return ""
	}
	return sha256Hex(data)
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// underRoot reports the root that contains path, or the empty string.
func underRoot(path string, roots []string) string {
	clean := filepath.Clean(path)
	if clean != path || !filepath.IsAbs(path) {
		return ""
	}
	for _, r := range roots {
		if clean == r || strings.HasPrefix(clean, r+"/") {
			return r
		}
	}
	return ""
}

// Created describes a folder the helper made, so removal can check it is still the same one.
type Created struct {
	Path string `json:"path"`
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"ino"`
}

// createDirs creates path below base through open handles without following links; folders above root
// must be root-owned and not writable by others, and folders it creates get uid:gid and mode 0750.
func createDirs(base, path, root string, rootUID, uid, gid int) ([]Created, error) { //nolint:gocognit
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	rootDepth := len(strings.Split(strings.TrimPrefix(root, "/"), "/"))
	if base == "" {
		base = "/"
	}
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var created []Created
	var cur strings.Builder
	cur.WriteString(strings.TrimSuffix(base, "/"))
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(fd)
			return created, fmt.Errorf("invalid path %s", path)
		}
		cur.WriteString("/" + part)
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && i+1 >= rootDepth {
			err = unix.Mkdirat(fd, part, modeFolder)
			if err != nil {
				_ = unix.Close(fd)
				return created, fmt.Errorf("create %s: %w", cur.String(), err)
			}
			next, err = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err == nil {
				err = unix.Fchown(next, uid, gid)
			}
			if err == nil {
				err = unix.Fchmod(next, modeFolder)
			}
			var st unix.Stat_t
			if err == nil {
				err = unix.Fstat(next, &st)
			}
			if err != nil {
				_ = unix.Close(fd)
				return created, fmt.Errorf("prepare %s: %w", cur.String(), err)
			}
			created = append(created, Created{Path: cur.String(), Dev: st.Dev, Ino: st.Ino})
		} else if err != nil {
			_ = unix.Close(fd)
			return created, fmt.Errorf("open %s: %w", cur.String(), err)
		}
		_ = unix.Close(fd)
		fd = next
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		if err != nil {
			_ = unix.Close(fd)
			return created, err
		}
		if i+1 < rootDepth && (int(st.Uid) != rootUID || st.Mode&0o002 != 0) {
			_ = unix.Close(fd)
			return created, fmt.Errorf("%s is not root-owned or is writable by others", cur.String())
		}
		if i+1 >= rootDepth && int(st.Uid) != rootUID && int(st.Uid) != uid {
			_ = unix.Close(fd)
			return created, fmt.Errorf("%s belongs to another account", cur.String())
		}
	}
	_ = unix.Close(fd)
	return created, nil
}

// openDirNoLinks opens the folder at path below base, refusing any link on the way.
func openDirNoLinks(base, path string) (int, error) {
	if base == "" {
		base = "/"
	}
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// removeTree deletes folder c through open handles while it is still the folder that was created.
func removeTree(c Created) error {
	parent, err := unix.Open(filepath.Dir(c.Path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(parent) //nolint:errcheck
	name := filepath.Base(c.Path)
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	if st.Dev != c.Dev || st.Ino != c.Ino {
		_ = unix.Close(fd)
		return fmt.Errorf("%s is no longer the folder the helper created", c.Path)
	}
	err = emptyDir(fd, c.Dev, 0)
	_ = unix.Close(fd)
	if err != nil {
		return err
	}
	return unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
}

func emptyDir(fd int, dev uint64, depth int) error {
	if depth > maxFolderDepth {
		return errors.New("folder tree too deep")
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		return err
	}
	d := os.NewFile(uintptr(dup), "dir")
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		err = unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			return err
		}
		if st.Dev != dev {
			return fmt.Errorf("%s is on another file system", name)
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			var child int
			child, err = unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			err = emptyDir(child, dev, depth+1)
			_ = unix.Close(child)
			if err != nil {
				return err
			}
			err = unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
		} else {
			err = unix.Unlinkat(fd, name, 0)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
