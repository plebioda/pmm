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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Exit codes of the helper's command lines.
const (
	ExitOK      = 0
	ExitFailed  = 1
	ExitUsage   = 2
	ExitRefused = 77
)

// Serve answers one connection that systemd passed as conn, identifying the peer by SO_PEERCRED.
func Serve(ctx context.Context, e *Engine, conn *os.File) error {
	cred, err := unix.GetsockoptUcred(int(conn.Fd()), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return fmt.Errorf("peer credentials: %w", err)
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, maxEnvelope+1), maxEnvelope+1).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	var env Envelope
	var resp Response
	err = DecodeStrict(line, &env)
	switch {
	case len(line) > maxEnvelope:
		resp = failed(refuse("request too large"))
	case err != nil:
		resp = failed(refuse("envelope: %s", err))
	default:
		caller := Caller{UID: int(cred.Uid), Frontend: FrontendSocket}
		if cred.Uid == 0 {
			caller.Frontend = FrontendRoot
			if env.Frontend == FrontendSudo && env.CallerUID != nil {
				caller = Caller{UID: *env.CallerUID, Frontend: FrontendSudo}
			}
		}
		ctx, cancel := context.WithTimeout(ctx, requestTimeout)
		defer cancel()
		resp = e.Handle(ctx, env, caller)
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(out, '\n'))
	return err
}

// Forward sends env to the executor's socket and returns its answer.
func Forward(paths Paths, env Envelope) (Response, error) {
	var resp Response
	data, err := json.Marshal(env)
	if err != nil {
		return resp, err
	}
	conn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(context.Background(), "unix", paths.Socket)
	if err != nil {
		return resp, fmt.Errorf("the executor socket %s: %w", paths.Socket, err)
	}
	defer conn.Close() //nolint:errcheck
	_, err = conn.Write(append(data, '\n'))
	if err != nil {
		return resp, err
	}
	answer, err := io.ReadAll(io.LimitReader(conn, maxAnswerBytes))
	if err != nil {
		return resp, err
	}
	err = json.Unmarshal(answer, &resp)
	if err != nil {
		return resp, fmt.Errorf("executor answer: %w", err)
	}
	return resp, nil
}

// identifySudoCaller names the account behind sudo in env; running as root itself needs no name.
func identifySudoCaller(paths Paths, env *Envelope) error {
	self, err := os.Executable()
	if err == nil {
		err = CheckTrustedChain(self, paths.RootUID)
	}
	if err != nil {
		return refuse("the helper is not safely installed: %s", err)
	}
	sudoUID := os.Getenv("SUDO_UID")
	if sudoUID == "" {
		return nil
	}
	uid, err := strconv.Atoi(sudoUID)
	if err != nil {
		return refuse("SUDO_UID is malformed")
	}
	p, _, err := LoadPolicy(paths)
	if err != nil {
		return refuse("no usable policy: %s", err)
	}
	if uid != p.UID {
		return refuse("caller uid %d is not the service account %s", uid, p.Account)
	}
	env.CallerUID, env.Frontend = &uid, FrontendSudo
	return nil
}

// FrontEnd runs one fixed command line: it identifies the caller, refuses one that is not the
// service account, and hands the request to the executor; it never runs an action itself.
func FrontEnd(paths Paths, verb string, group Group, stdin io.Reader) (Response, int) {
	env := Envelope{Verb: verb, Group: group}
	if verb != VerbCheck {
		data, err := io.ReadAll(io.LimitReader(stdin, maxEnvelope+1))
		if err != nil || len(data) > maxEnvelope {
			return failed(refuse("request missing or too large")), ExitRefused
		}
		env.Request = data
	}
	if os.Geteuid() == 0 {
		err := identifySudoCaller(paths, &env)
		if err != nil {
			return failed(err), ExitRefused
		}
	}
	resp, err := Forward(paths, env)
	if err != nil {
		return failed(err), ExitFailed
	}
	switch {
	case resp.OK:
		return resp, ExitOK
	case resp.Refused:
		return resp, ExitRefused
	default:
		return resp, ExitFailed
	}
}
