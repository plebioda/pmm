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

// Package main is pmm-operations, the host admin's command for Operations permissions.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/percona/pmm/agent/operations"
)

const usage = `pmm-operations: the host admin's command for what Operations may do as root on this host.

  setup --account <name> --elevation sudo|socket [--print-rules]
  teardown                        close the way in; limits, grants and history stay
  grant <groups or preset> --for 4h | --until <RFC 3339 time> | --default | --permanent [--yes]
  approve <code> [--yes]          approve this host's part of one operation's plan
  adopt [--yes]                   let the helper remove an install made without it
  requests                        list plans waiting for approval
  drop <grant id> | --all | --operation <id> | --group <group>
  status [--json]
  ceiling <group> off|host|pmm
  longest <group> <duration>|once|permanent
  default-length <duration>
  paths [add|remove <root>]
  rules                           print the sudo rules for this host
  show [<action>]                 what each action does and checks
  expire                          remove grants that have ended (run by a timer)

groups: mongodb-service, mongodb-config, mongodb-packages, mongodb-remove
presets: install, manage, upgrade, uninstall, all`

var paths = operations.DefaultPaths

func main() {
	if len(os.Args) == 1 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(operations.ExitUsage)
	}
	if os.Getuid() != 0 {
		fail(errors.New("run it as root"))
	}
	self, err := os.Executable()
	if err == nil {
		err = checkTrusted(self)
	}
	if err != nil {
		fail(err)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "setup":
		err = setup(args)
	case "teardown":
		err = teardown()
	case "grant":
		err = grant(args)
	case "approve":
		err = approve(args)
	case "adopt":
		err = adopt(args)
	case "requests":
		err = requests()
	case "drop":
		err = drop(args)
	case "status":
		err = status(args)
	case "ceiling":
		err = ceiling(args)
	case "longest":
		err = longest(args)
	case "default-length":
		err = defaultLength(args)
	case "paths":
		err = pathRoots(args)
	case "rules":
		err = rules()
	case "show":
		show(args)
	case "expire":
		err = expire()
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(operations.ExitUsage)
	}
	if err != nil {
		fail(err)
	}
}

// say writes one line of the command's answer to standard output.
func say(args ...any) {
	_, _ = fmt.Fprintln(os.Stdout, args...)
}

func sayf(format string, args ...any) {
	_, _ = fmt.Fprintf(os.Stdout, format, args...)
}

// localTime shows t in the host's own time zone, which the admin at its terminal expects.
func localTime(t time.Time, layout string) string {
	return t.Local().Format(layout) //nolint:gosmopolitan
}

func checkTrusted(path string) error {
	return operations.CheckTrustedChain(path, paths.RootUID)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "pmm-operations:", err)
	os.Exit(1)
}

func audit(rec operations.AuditRecord) error {
	rec.Caller, rec.Frontend = adminName(), operations.FrontendRoot
	return operations.Audit(paths, rec)
}

func adminName() string {
	name := "root"
	if s := os.Getenv("SUDO_USER"); s != "" {
		name = "root (sudo from " + operations.Sanitize(s) + ")"
	}
	return name
}

func ask(question string, yes bool) bool {
	if yes {
		return true
	}
	fmt.Fprint(os.Stderr, question+" [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

func lockedPolicy() (*operations.Policy, func(), error) {
	e := operations.NewEngine()
	unlock, err := e.Lock()
	if err != nil {
		return nil, nil, err
	}
	p, _, err := operations.LoadPolicy(paths)
	if err != nil {
		unlock()
		return nil, nil, fmt.Errorf("%w (run pmm-operations setup first)", err)
	}
	return p, unlock, nil
}

func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	account := fs.String("account", "pmm-agent", "the service account pmm-agent runs as")
	elevation := fs.String("elevation", operations.ElevationSudo, "sudo or socket")
	printRules := fs.Bool("print-rules", false, "print the sudo rules instead of writing them")
	_ = fs.Parse(args)
	for _, f := range []string{paths.Helper, paths.Admin} {
		err := checkTrusted(f)
		if err != nil {
			return err
		}
	}
	uid, gid, err := operations.LookupUser(*account)
	if err != nil {
		return err
	}
	if uid == 0 {
		return errors.New("the service account must not be root")
	}
	grp, err := user.LookupGroupId(strconv.Itoa(gid))
	if err != nil {
		return err
	}
	now := time.Now()
	p := operations.DefaultPolicy(*account, uid, gid, *elevation, now)
	old, _, loadErr := operations.LoadPolicy(paths)
	if loadErr == nil {
		p.Ceilings, p.Longest, p.DefaultLength, p.PathRoots = old.Ceilings, old.Longest, old.DefaultLength, old.PathRoots
	}
	err = p.Validate()
	if err != nil {
		return err
	}
	if *printRules {
		sayf("%s", operations.SudoRules(paths, &p))
		return nil
	}
	err = operations.PrepareLayout(paths, &p)
	if err != nil {
		return err
	}
	err = operations.SavePolicy(paths, &p)
	if err != nil {
		return err
	}
	fingerprint, err := operations.EnsureHostKey(paths)
	if err != nil {
		return err
	}
	for name, body := range operations.Units(paths, grp.Name) {
		err = os.WriteFile(filepath.Join(paths.SystemdDir, name), []byte(body), 0o644) //nolint:gosec,mnd
		if err != nil {
			return err
		}
	}
	for _, c := range [][]string{{"daemon-reload"}, {"enable", "--now", "pmm-operations.socket", "pmm-operations-expire.timer"}} {
		err = systemctl(c...)
		if err != nil {
			return err
		}
	}
	switch *elevation {
	case operations.ElevationSudo:
		err = writeSudoers(&p)
	default:
		err = removeFile(paths.Sudoers)
	}
	if err != nil {
		return err
	}
	err = audit(operations.AuditRecord{Event: "setup", Result: "ok", Values: map[string]string{"account": *account, "elevation": *elevation}})
	if err != nil {
		return err
	}
	sayf("Set up for %s (uid %d) through %s.\nHost key sha256 %s\nEvery group's ceiling is host; nothing is granted yet. "+
		"Next: pmm-operations grant install --for 4h, or approve an operation's code.\n",
		*account, uid, *elevation, fingerprint)
	return nil
}

// teardown removes the sudo rules and the systemd units, waiting for a running action to finish first.
func teardown() error {
	_, _, err := operations.LoadPolicy(paths)
	if errors.Is(err, os.ErrNotExist) {
		sayf("Nothing to do: this host was never set up.\n")
		return nil
	}
	unlock, err := operations.NewEngine().Lock()
	if err != nil {
		return err
	}
	defer unlock()
	errs := []error{
		removeFile(paths.Sudoers),
		systemctl("disable", "--now", "pmm-operations.socket", "pmm-operations-expire.timer"),
	}
	for name := range operations.Units(paths, "") {
		errs = append(errs, removeFile(filepath.Join(paths.SystemdDir, name)))
	}
	errs = append(errs, systemctl("daemon-reload"))
	err = errors.Join(errs...)
	if err != nil {
		return err
	}
	err = audit(operations.AuditRecord{Event: "teardown", Result: "ok"})
	if err != nil {
		return err
	}
	sayf("PMM can no longer act as root on this host. Limits, grants and history stay; run setup to open it again.\n")
	return nil
}

func removeFile(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func systemctl(args ...string) error {
	out, err := exec.CommandContext(context.Background(), "systemctl", args...).CombinedOutput() //nolint:gosec
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), out)
	}
	return nil
}

func writeSudoers(p *operations.Policy) error {
	tmp := filepath.Join(filepath.Dir(paths.Sudoers), ".pmm-operations.tmp")
	// sudo wants its rules 0440.
	err := os.WriteFile(tmp, []byte(operations.SudoRules(paths, p)), 0o440) //nolint:gosec,mnd
	if err != nil {
		return err
	}
	out, err := exec.CommandContext(context.Background(), "visudo", "-cf", tmp).CombinedOutput() //nolint:gosec
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("visudo rejects the rules: %s", out)
	}
	return os.Rename(tmp, paths.Sudoers)
}

func grant(args []string) error {
	fs := flag.NewFlagSet("grant", flag.ExitOnError)
	forD := fs.Duration("for", 0, "grant for this long, e.g. 4h")
	until := fs.String("until", "", "grant until this RFC 3339 time")
	def := fs.Bool("default", false, "grant for the host's default length")
	perm := fs.Bool("permanent", false, "grant until dropped")
	yes := fs.Bool("yes", false, "do not ask")
	_ = fs.Parse(reorder(args, map[string]bool{"for": true, "until": true}))
	groups, err := operations.ResolveGroups(fs.Args())
	if err != nil {
		return err
	}
	kinds := 0
	for _, set := range []bool{*forD != 0, *until != "", *def, *perm} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("choose exactly one of --for, --until, --default, --permanent")
	}
	kind, untilT := operations.KindFor, time.Time{}
	switch {
	case *until != "":
		untilT, err = time.Parse(time.RFC3339, *until)
		if err != nil {
			return fmt.Errorf("--until: %w", err)
		}
	case *def:
		kind = operations.KindDefault
	case *perm:
		kind = operations.KindPermanent
	}
	p, unlock, err := lockedPolicy()
	if err != nil {
		return err
	}
	defer unlock()
	g, err := operations.NewStandingGrant(p, groups, kind, *forD, untilT, time.Now(), adminName())
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "This lets %s run these actions as root on this host:\n", p.Account)
	for _, group := range groups {
		for _, name := range actionNames(group) {
			fmt.Fprintf(os.Stderr, "  %-22s %s\n", name, operations.Actions[name].Describe)
		}
	}
	if kind == operations.KindPermanent {
		fmt.Fprintln(os.Stderr, "until you drop it. A permanent grant never ends by itself.")
	} else {
		fmt.Fprintf(os.Stderr, "until %s.\n", localTime(g.Ends, time.RFC1123))
	}
	if slices.Contains(groups, operations.GroupRemove) {
		fmt.Fprintln(os.Stderr, "Warning: mongodb-remove deletes MongoDB packages, config and data folders the helper created.")
	}
	if !ask("Grant?", *yes) {
		return errors.New("not granted")
	}
	err = audit(operations.AuditRecord{Event: "grant", GrantID: g.ID, Result: "ok", Values: map[string]string{"groups": groupList(groups), "kind": string(kind)}})
	if err != nil {
		return err
	}
	err = operations.SaveGrant(paths, g)
	if err != nil {
		return err
	}
	say("granted", g.ID)
	return nil
}

func reorder(args []string, valued map[string]bool) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if valued[name] && !strings.Contains(a, "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func actionNames(group operations.Group) []string {
	var names []string
	for name, def := range operations.Actions {
		if def.Group == group {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func groupList(groups []operations.Group) string {
	s := make([]string, len(groups))
	for i, g := range groups {
		s[i] = string(g)
	}
	return strings.Join(s, ",")
}

func approve(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	yes := fs.Bool("yes", false, "do not ask")
	_ = fs.Parse(reorder(args, nil))
	if fs.NArg() != 1 {
		return errors.New("usage: pmm-operations approve <code>")
	}
	code := strings.ToUpper(fs.Arg(0))
	p, unlock, err := lockedPolicy()
	if err != nil {
		return err
	}
	defer unlock()
	now := time.Now()
	plan, err := operations.LoadRequest(paths, p, code, now)
	if err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, operations.DescribePlan(plan))
	g, err := operations.NewOnceGrant(p, plan, now, adminName())
	if err != nil {
		return err
	}
	if !ask("\nApprove this host's part of the plan? It ends when the operation ends.", *yes) {
		return errors.New("not approved")
	}
	err = audit(operations.AuditRecord{
		Event: "approve", GrantID: g.ID, OperationID: plan.OperationID, Result: "ok",
		Values: map[string]string{"code": code, "groups": groupList(g.Groups)},
	})
	if err != nil {
		return err
	}
	err = operations.SaveGrant(paths, g)
	if err != nil {
		return err
	}
	say("approved", g.ID)
	return nil
}

func adopt(args []string) error {
	fs := flag.NewFlagSet("adopt", flag.ExitOnError)
	yes := fs.Bool("yes", false, "do not ask")
	_ = fs.Parse(args)
	p, unlock, err := lockedPolicy()
	if err != nil {
		return err
	}
	defer unlock()
	rec, err := operations.LoadRecords(paths)
	if err != nil {
		return err
	}
	a, err := operations.NewEngine().FindAdoption(context.Background(), p, rec)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Operations install %s was made without the helper. After this, an approved uninstall may remove:\n", a.RunID)
	for _, f := range a.Files {
		fmt.Fprintln(os.Stderr, "  file    ", f)
	}
	for _, name := range a.Packages {
		fmt.Fprintln(os.Stderr, "  package ", name)
	}
	for _, d := range a.Dirs {
		fmt.Fprintln(os.Stderr, "  folder  ", d.Path, "and everything in it")
	}
	for _, s := range a.Skipped {
		fmt.Fprintln(os.Stderr, "  kept    ", s)
	}
	if !ask("Hand these over to the helper? Nothing is removed now.", *yes) {
		return errors.New("not adopted")
	}
	err = audit(operations.AuditRecord{Event: "adopt", Result: "ok", Values: map[string]string{"run_id": a.RunID}})
	if err != nil {
		return err
	}
	a.Apply(rec, time.Now().UTC())
	err = operations.SaveRecords(paths, rec)
	if err != nil {
		return err
	}
	say("adopted", a.RunID)
	return nil
}

func requests() error {
	entries, err := os.ReadDir(paths.Requests)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if before, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			say(operations.Sanitize(before))
		}
	}
	return nil
}

func drop(args []string) error {
	fs := flag.NewFlagSet("drop", flag.ExitOnError)
	all := fs.Bool("all", false, "drop every grant")
	op := fs.String("operation", "", "drop the once grant of this operation")
	var groups multi
	fs.Var(&groups, "group", "drop every grant that includes this group")
	_ = fs.Parse(reorder(args, map[string]bool{"operation": true, "group": true}))
	f := operations.DropFilter{All: *all, OperationID: *op}
	for _, g := range groups {
		f.Groups = append(f.Groups, operations.Group(g))
	}
	if fs.NArg() == 1 {
		f.GrantID = fs.Arg(0)
	}
	if f.Empty() {
		return errors.New("name a grant id, or use --all, --operation or --group")
	}
	e := operations.NewEngine()
	unlock, err := e.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	who := operations.AuditRecord{Caller: adminName(), Frontend: operations.FrontendRoot}
	dropped, err := operations.DropGrants(paths, f, who)
	if err != nil {
		return err
	}
	sayf("dropped %d grant(s) %s\n", len(dropped), strings.Join(dropped, " "))
	return nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	p, _, err := operations.LoadPolicy(paths)
	if err != nil {
		return err
	}
	grants, err := operations.LoadGrants(paths)
	if err != nil {
		return err
	}
	now := time.Now()
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"policy": p, "grants": grants, "now": now.UTC()})
	}
	sayf("Account %s (uid %d) through %s; path roots %s\n\n", p.Account, p.UID, p.Elevation, strings.Join(p.PathRoots, " "))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0) //nolint:mnd
	_, _ = fmt.Fprintln(w, "GROUP\tCEILING\tLONGEST\tGRANTED")
	for _, g := range operations.Groups {
		var by []string
		for _, gr := range grants {
			if gr.Active(now) && slices.Contains(gr.Groups, g) {
				by = append(by, describeGrant(gr))
			}
		}
		if len(by) == 0 {
			by = []string{"-"}
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", g, p.Ceilings[g], p.Longest[g], strings.Join(by, "; "))
	}
	return w.Flush()
}

func describeGrant(g *operations.Grant) string {
	switch g.Kind {
	case operations.KindPermanent:
		return g.ID + " permanent"
	case operations.KindOnce:
		return fmt.Sprintf("%s once for operation %s, until %s", g.ID, g.Plan.OperationID, localTime(g.Ends, time.Stamp))
	default:
		return fmt.Sprintf("%s until %s", g.ID, localTime(g.Ends, time.Stamp))
	}
}

func changePolicy(event string, values map[string]string, change func(p *operations.Policy) error) error {
	p, unlock, err := lockedPolicy()
	if err != nil {
		return err
	}
	defer unlock()
	err = change(p)
	if err != nil {
		return err
	}
	p.Changed = time.Now().UTC()
	err = audit(operations.AuditRecord{Event: event, Result: "ok", Values: values})
	if err != nil {
		return err
	}
	return operations.SavePolicy(paths, p)
}

func ceiling(args []string) error {
	if len(args) != 2 { //nolint:mnd
		return errors.New("usage: pmm-operations ceiling <group> off|host|pmm")
	}
	g, c := operations.Group(args[0]), operations.Ceiling(args[1])
	if !slices.Contains(operations.Groups, g) {
		return fmt.Errorf("unknown group %s", operations.Sanitize(args[0]))
	}
	return changePolicy("ceiling", map[string]string{"group": string(g), "ceiling": string(c)}, func(p *operations.Policy) error {
		p.Ceilings[g] = c
		return p.Validate()
	})
}

func longest(args []string) error {
	if len(args) != 2 { //nolint:mnd
		return errors.New("usage: pmm-operations longest <group> <duration>|once|permanent")
	}
	g := operations.Group(args[0])
	if !slices.Contains(operations.Groups, g) {
		return fmt.Errorf("unknown group %s", operations.Sanitize(args[0]))
	}
	return changePolicy("longest", map[string]string{"group": string(g), "longest": args[1]}, func(p *operations.Policy) error {
		p.Longest[g] = args[1]
		return p.Validate()
	})
}

func defaultLength(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: pmm-operations default-length <duration>")
	}
	return changePolicy("default-length", map[string]string{"default_length": args[0]}, func(p *operations.Policy) error {
		p.DefaultLength = args[0]
		return p.Validate()
	})
}

func pathRoots(args []string) error {
	if len(args) == 0 || args[0] == "list" {
		p, _, err := operations.LoadPolicy(paths)
		if err != nil {
			return err
		}
		say(strings.Join(p.PathRoots, "\n"))
		return nil
	}
	if len(args) != 2 || (args[0] != "add" && args[0] != "remove") {
		return errors.New("usage: pmm-operations paths [list | add <root> | remove <root>]")
	}
	return changePolicy("paths", map[string]string{args[0]: args[1]}, func(p *operations.Policy) error {
		if args[0] == "add" {
			err := operations.ValidatePathRoot(args[1])
			if err != nil {
				return err
			}
			if !slices.Contains(p.PathRoots, args[1]) {
				p.PathRoots = append(p.PathRoots, args[1])
			}
			return nil
		}
		p.PathRoots = slices.DeleteFunc(p.PathRoots, func(r string) bool { return r == args[1] })
		return nil
	})
}

func rules() error {
	p, _, err := operations.LoadPolicy(paths)
	if err != nil {
		return err
	}
	sayf("%s", operations.SudoRules(paths, p))
	return nil
}

func show(args []string) {
	names := make([]string, 0, len(operations.Actions))
	for name := range operations.Actions {
		if len(args) == 0 || slices.Contains(args, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		def := operations.Actions[name]
		sayf("%s  [%s]\n  %s\n  needs root because %s\n", name, def.Group, def.Describe, def.Why)
	}
}

func expire() error {
	e := operations.NewEngine()
	unlock, err := e.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	gone, err := operations.ExpireGrants(paths, time.Now())
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		say("expired", strings.Join(gone, " "))
	}
	return nil
}
