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

// Package main is the Operations helper: fixed command lines that hand one privileged request
// to the root executor, and the executor itself, which systemd starts per connection.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/percona/pmm/agent/operations"
)

const usage = `usage: helper run <group> | helper check | helper drop   (the request is JSON on standard input)
groups: mongodb-service, mongodb-config, mongodb-packages, mongodb-remove`

func main() {
	args := os.Args[1:]
	var verb string
	var group operations.Group
	switch {
	case len(args) == 1 && args[0] == "serve":
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "helper serve runs only as root, started by systemd")
			os.Exit(operations.ExitUsage)
		}
		err := operations.Serve(context.Background(), operations.NewEngine(), os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "helper serve:", err)
			os.Exit(operations.ExitFailed)
		}
		return
	case len(args) == 2 && args[0] == operations.VerbRun:
		verb, group = operations.VerbRun, operations.Group(args[1])
	case len(args) == 1 && (args[0] == operations.VerbCheck || args[0] == operations.VerbDrop):
		verb = args[0]
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(operations.ExitUsage)
	}
	resp, code := operations.FrontEnd(operations.DefaultPaths, verb, group, os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	err := enc.Encode(resp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pmm-operations helper:", err)
		os.Exit(operations.ExitFailed)
	}
	if !resp.OK {
		fmt.Fprintln(os.Stderr, "pmm-operations helper:", resp.Error)
	}
	os.Exit(code)
}
