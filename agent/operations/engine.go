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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Verbs of the fixed command lines.
const (
	VerbRun   = "run"
	VerbCheck = "check"
	VerbDrop  = "drop"
)

// Frontends a request can arrive through.
const (
	FrontendSudo   = "sudo"
	FrontendSocket = "socket"
	FrontendRoot   = "root"
)

// Request is one action pmm-agent asks for; it never holds a secret.
type Request struct {
	Action      string            `json:"action"`
	OperationID string            `json:"operation_id,omitempty"`
	Args        map[string]string `json:"args,omitempty"`
}

// Envelope carries a request from the elevated front end to the executor over the socket.
type Envelope struct {
	Verb      string          `json:"verb"`
	Group     Group           `json:"group,omitempty"`
	CallerUID *int            `json:"caller_uid,omitempty"`
	Frontend  string          `json:"frontend,omitempty"`
	Request   json.RawMessage `json:"request,omitempty"`
}

// FileChange is a file's hash before and after an action.
type FileChange struct {
	Path   string `json:"path"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Receipt is what an action did, returned to pmm-agent and kept in the audit file.
type Receipt struct {
	Action      string            `json:"action"`
	Group       Group             `json:"group"`
	OperationID string            `json:"operation_id,omitempty"`
	GrantID     string            `json:"grant_id"`
	Values      map[string]string `json:"values,omitempty"`
	Files       []FileChange      `json:"files,omitempty"`
	Output      string            `json:"output,omitempty"`
}

// Response is the executor's answer.
type Response struct {
	OK      bool         `json:"ok"`
	Refused bool         `json:"refused,omitempty"`
	Error   string       `json:"error,omitempty"`
	Receipt *Receipt     `json:"receipt,omitempty"`
	Check   *CheckResult `json:"check,omitempty"`
	Dropped []string     `json:"dropped,omitempty"`
}

// Caller is who sent a request, as the kernel or sudo reported it.
type Caller struct {
	UID      int
	Frontend string
}

// Runner runs a host command and returns the tail of its combined output.
type Runner interface {
	Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec
	cmd.Env = []string{"PATH=" + commandPath, "LANG=C", "LC_ALL=C", "HOME=/root", "DEBIAN_FRONTEND=noninteractive"}
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if len(out) > outputTail {
		out = out[len(out)-outputTail:]
	}
	if err != nil {
		return string(out), fmt.Errorf("%s: %w", name, err)
	}
	return string(out), nil
}

// Engine decides and performs requests; it is the only code that runs actions.
type Engine struct {
	Paths      Paths
	Now        func() time.Time
	Runner     Runner
	LookupUser func(name string) (int, int, error)
}

// NewEngine returns the engine for a real host.
func NewEngine() *Engine {
	return &Engine{Paths: DefaultPaths, Now: time.Now, Runner: execRunner{}}
}

// The audit result of a removal that left a folder the helper did not create.
const resultKept = "kept"

type refusal struct {
	msg string
	// kept marks a removal the helper declined because the target is not its own, which is no failure.
	kept bool
}

func (r refusal) Error() string { return r.msg }

func refuse(format string, args ...any) error {
	return refusal{msg: fmt.Sprintf(format, args...)}
}

func failed(err error) Response {
	if r, ok := errors.AsType[refusal](err); ok {
		return Response{Refused: true, Error: r.msg}
	}
	return Response{Error: err.Error()}
}

// Lock takes the host-wide lock for actions and state changes.
func (e *Engine) Lock() (func(), error) {
	fd, err := unix.Open(e.Paths.Lock, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, modePrivate)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	err = unix.Flock(fd, unix.LOCK_EX)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("lock: %w", err)
	}
	return func() { _ = unix.Close(fd) }, nil
}

func (e *Engine) callerName(c Caller, p *Policy) string {
	switch {
	case c.UID == 0:
		return "root"
	case p != nil && c.UID == p.UID:
		return p.Account
	default:
		return fmt.Sprintf("uid:%d", c.UID)
	}
}

// authorizeCaller enforces I7 and I12: only the recorded account through the one active path, or root.
func authorizeCaller(verb string, c Caller, p *Policy) error {
	if c.Frontend == FrontendRoot && c.UID == 0 {
		return nil
	}
	if p == nil {
		return refuse("no usable policy on this host")
	}
	if c.UID != p.UID {
		return refuse("caller uid %d is not the service account %s", c.UID, p.Account)
	}
	// check changes nothing, so the account may ask through either front.
	if c.Frontend != p.Elevation && verb != VerbCheck {
		return refuse("this host allows elevation only through %s", p.Elevation)
	}
	return nil
}

// Handle answers one envelope from caller.
func (e *Engine) Handle(ctx context.Context, env Envelope, c Caller) Response {
	policy, policyHash, policyErr := LoadPolicy(e.Paths)
	if policyErr != nil {
		policy = nil
	}
	err := authorizeCaller(env.Verb, c, policy)
	if err != nil {
		_ = Audit(e.Paths, AuditRecord{Event: "refused", Caller: e.callerName(c, policy), Frontend: c.Frontend, Result: "refused", Detail: err.Error()})
		return failed(err)
	}
	switch env.Verb {
	case VerbCheck:
		res := e.check(c, policy, policyHash, policyErr)
		return Response{OK: true, Check: res}
	case VerbDrop:
		return e.drop(env, c, policy)
	case VerbRun:
		if policyErr != nil {
			return failed(refuse("no usable policy on this host: %s", policyErr))
		}
		return e.run(ctx, env, c, policy)
	default:
		return failed(refuse("unknown verb"))
	}
}

func (e *Engine) drop(env Envelope, c Caller, p *Policy) Response {
	var req DropRequest
	err := DecodeStrict(env.Request, &req)
	if err != nil {
		return failed(refuse("drop request: %s", err))
	}
	if req.Empty() {
		return failed(refuse("drop request selects nothing"))
	}
	err = ValidatePMMUser(req.PMMUser)
	if err != nil {
		return failed(refuse("drop request: %s", err))
	}
	unlock, err := e.Lock()
	if err != nil {
		return failed(err)
	}
	defer unlock()
	who := AuditRecord{Caller: e.callerName(c, p), Frontend: c.Frontend, PMMUser: req.PMMUser}
	if !req.ConfirmPermanent {
		grants, err := LoadGrants(e.Paths)
		if err != nil {
			return failed(err)
		}
		if id := permanentSelected(grants, req.DropFilter); id != "" {
			err = refuse("grant %s is permanent: a host admin made it, so a drop must confirm it", id)
			rec := who
			rec.Event, rec.GrantID, rec.Result, rec.Detail = "refused", id, "refused", err.Error()
			_ = Audit(e.Paths, rec)
			return failed(err)
		}
	}
	dropped, err := DropGrants(e.Paths, req.DropFilter, who)
	if err != nil {
		return failed(err)
	}
	return Response{OK: true, Dropped: dropped}
}

// DropGrants removes the grants f selects and audits each as who; it works without a policy (I11).
func DropGrants(paths Paths, f DropFilter, who AuditRecord) ([]string, error) {
	grants, err := LoadGrants(paths)
	if err != nil {
		return nil, err
	}
	dropped := []string{}
	for _, g := range grants {
		if !f.Matches(g) {
			continue
		}
		err = DeleteGrant(paths, g.ID)
		if err != nil {
			return dropped, err
		}
		dropped = append(dropped, g.ID)
		opID := ""
		if g.Plan != nil {
			opID = g.Plan.OperationID
		}
		rec := who
		rec.Event, rec.GrantID, rec.OperationID, rec.Result = "drop", g.ID, opID, "ok"
		_ = Audit(paths, rec)
	}
	return dropped, nil
}

// authorization is the grant that allows one call.
type authorization struct {
	grant   *Grant
	planKey string
	viaOnce bool
	label   string
}

func (e *Engine) authorize(req *Request, def *ActionDef, p *Policy, grants []*Grant, rec *Records) (*authorization, error) {
	now := e.Now()
	if p.Ceilings[def.Group] == CeilingOff {
		return nil, refuse("%s is off on this host", def.Group)
	}
	for _, g := range grants {
		key, ok := g.planAction(req.Action, req.Args, req.OperationID, now)
		if ok {
			return &authorization{grant: g, planKey: key, viaOnce: true, label: g.ID}, nil
		}
	}
	for _, g := range grants {
		if g.coversStanding(def.Group, p, now) {
			return &authorization{grant: g, label: g.ID}, nil
		}
	}
	if def.Group == GroupRemove && req.OperationID != "" && def.createdBy != nil && def.createdBy(e.Paths, rec, req.Args) == req.OperationID {
		for _, g := range grants {
			if g.Plan != nil && g.Plan.OperationID == req.OperationID && g.Active(now) {
				return &authorization{grant: g, label: ownRollback + g.ID}, nil
			}
			if g.coversStanding(GroupConfig, p, now) || g.coversStanding(GroupPackages, p, now) {
				return &authorization{grant: g, label: ownRollback + g.ID}, nil
			}
		}
	}
	return nil, refuse("no grant on this host allows %s (%s)", req.Action, def.Group)
}

func (e *Engine) run(ctx context.Context, env Envelope, c Caller, p *Policy) Response {
	var req Request
	err := DecodeStrict(env.Request, &req)
	if err != nil {
		return failed(refuse("request: %s", err))
	}
	def, ok := Actions[req.Action]
	if !ok {
		return failed(refuse("unknown action %s", Sanitize(req.Action)))
	}
	if def.Group != env.Group {
		return failed(refuse("%s belongs to %s, not %s", req.Action, def.Group, Sanitize(string(env.Group))))
	}
	if req.OperationID != "" && !idPattern.MatchString(req.OperationID) {
		return failed(refuse("operation id is malformed"))
	}
	for k, v := range req.Args {
		if !slices.Contains(def.Args, k) {
			return failed(refuse("%s takes no value %s", req.Action, Sanitize(k)))
		}
		if len(v) > 256 || strings.ContainsAny(v, "\x00\n\r") {
			return failed(refuse("value %s is too long or has control characters", k))
		}
	}
	unlock, err := e.Lock()
	if err != nil {
		return failed(err)
	}
	defer unlock()
	grants, err := LoadGrants(e.Paths)
	if err != nil {
		return failed(refuse("grants are not usable: %s", err))
	}
	rec, err := LoadRecords(e.Paths)
	if err != nil {
		return failed(refuse("records are not usable: %s", err))
	}
	caller := e.callerName(c, p)
	base := AuditRecord{Caller: caller, Frontend: c.Frontend, Action: req.Action, Group: def.Group, OperationID: req.OperationID, Values: req.Args}
	auth, err := e.authorize(&req, def, p, grants, rec)
	if err != nil {
		r := base
		r.Event, r.Result, r.Detail = "refused", "refused", err.Error()
		_ = Audit(e.Paths, r)
		return failed(err)
	}
	if auth.viaOnce {
		if auth.grant.Used == nil {
			auth.grant.Used = make(map[string]int)
		}
		auth.grant.Used[auth.planKey]++
		err = SaveGrant(e.Paths, auth.grant)
		if err != nil {
			return failed(err)
		}
	}
	start := base
	start.Event, start.GrantID, start.Result = "start", auth.label, "pending"
	err = Audit(e.Paths, start)
	if err != nil {
		return failed(refuse("the audit record could not be written, so the action does not run: %s", err))
	}
	x := &actionCtx{e: e, ctx: ctx, policy: p, rec: rec, req: &req, viaOnce: auth.viaOnce}
	receipt, err := def.run(x, req.Args)
	if receipt == nil {
		receipt = &Receipt{}
	}
	receipt.Action, receipt.Group, receipt.OperationID, receipt.GrantID = req.Action, def.Group, req.OperationID, auth.label
	if x.recordsChanged {
		saveErr := SaveRecords(e.Paths, rec)
		if saveErr != nil && err == nil {
			err = saveErr
		}
	}
	done := base
	done.Event, done.GrantID = "done", auth.label
	if err != nil {
		done.Result, done.Detail = "failed", err.Error()
		if r, ok := errors.AsType[refusal](err); ok {
			done.Result = "refused"
			if r.kept {
				done.Result = resultKept
			}
		}
		_ = Audit(e.Paths, done)
		resp := failed(err)
		resp.Receipt = receipt
		return resp
	}
	done.Result = "ok"
	_ = Audit(e.Paths, done)
	return Response{OK: true, Receipt: receipt}
}

// actionCtx is what an action sees while it runs.
type actionCtx struct {
	e              *Engine
	ctx            context.Context //nolint:containedctx
	policy         *Policy
	rec            *Records
	req            *Request
	viaOnce        bool
	recordsChanged bool
}

func (x *actionCtx) paths() Paths { return x.e.Paths }

func (x *actionCtx) runCmd(timeout time.Duration, name string, args ...string) (string, error) {
	return x.e.Runner.Run(x.ctx, timeout, name, args...)
}

func (x *actionCtx) now() time.Time { return x.e.Now().UTC() }

func hostName() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}
