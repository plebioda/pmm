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
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// localhostExceptionKey is mongod's switch for letting an unauthenticated local client create the first user.
const localhostExceptionKey = "setParameter.enableLocalhostAuthBypass"

var configAllowlist = []string{
	"net.bindIp", "net.bindIpAll", "net.port", "net.ipv6", "net.maxIncomingConnections",
	"net.unixDomainSocket.enabled", "net.unixDomainSocket.pathPrefix", "net.unixDomainSocket.filePermissions",
	"storage.dbPath", "storage.directoryPerDB", "storage.engine", "storage.wiredTiger.engineConfig.cacheSizeGB",
	"security.authorization", "security.keyFile", "security.clusterAuthMode", "security.javascriptEnabled",
	"replication.replSetName", "replication.oplogSizeMB",
	"processManagement.fork", "processManagement.pidFilePath", "processManagement.timeZoneInfo",
	"systemLog.destination", "systemLog.path", "systemLog.logAppend", "systemLog.logRotate", "systemLog.verbosity",
	"systemLog.quiet", "systemLog.timeStampFormat",
	"operationProfiling.mode", "operationProfiling.slowOpThresholdMs", "operationProfiling.slowOpSampleRate",
	localhostExceptionKey,
}

var securityKeys = []string{
	"net.bindIp", "net.bindIpAll", "net.port", "net.unixDomainSocket.enabled", "net.unixDomainSocket.pathPrefix",
	"net.unixDomainSocket.filePermissions", "storage.dbPath", "storage.engine", "security.authorization",
	"security.keyFile", "security.clusterAuthMode", "security.javascriptEnabled", "replication.replSetName",
	localhostExceptionKey,
}

var pidFiles = []string{"/var/run/mongod.pid", "/run/mongod.pid"}

// parseConfig parses mongod YAML strictly into dotted keys: no anchors, aliases, tags, merge keys,
// sequences or duplicate keys, and only allowlisted keys.
func parseConfig(data []byte) (map[string]string, error) {
	return parseYAMLConfig(data, true)
}

// parseConfigLenient parses an existing config for comparison, without the allowlist.
func parseConfigLenient(data []byte) (map[string]string, error) {
	return parseYAMLConfig(data, false)
}

func parseYAMLConfig(data []byte, allowlist bool) (map[string]string, error) {
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("config is larger than %d bytes", maxConfigBytes)
	}
	var doc yaml.Node
	err := yaml.Unmarshal(data, &doc)
	if err != nil {
		return nil, fmt.Errorf("config is not valid YAML: %w", err)
	}
	out := make(map[string]string)
	if doc.Kind == 0 {
		return out, nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("config must be one YAML mapping")
	}
	err = flatten(doc.Content[0], "", 0, allowlist, out)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func flatten(n *yaml.Node, prefix string, depth int, allowlist bool, out map[string]string) error {
	if depth > maxConfigDepth {
		return errors.New("config is nested too deeply")
	}
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("config uses an anchor, alias or tag near %s", prefix)
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := make(map[string]bool)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Style&yaml.TaggedStyle != 0 || k.Anchor != "" {
				return fmt.Errorf("config has a key that is not a plain string near %s", prefix)
			}
			if k.Value == "<<" {
				return errors.New("config uses a merge key")
			}
			if seen[k.Value] {
				return fmt.Errorf("config repeats the key %s", Sanitize(prefix+k.Value))
			}
			seen[k.Value] = true
			err := flatten(v, prefix+k.Value+".", depth+1, allowlist, out)
			if err != nil {
				return err
			}
		}
		return nil
	case yaml.ScalarNode:
		key := strings.TrimSuffix(prefix, ".")
		if allowlist && !slices.Contains(configAllowlist, key) {
			return fmt.Errorf("config key %s is not on the allowlist", Sanitize(key))
		}
		out[key] = n.Value
		return nil
	case yaml.SequenceNode:
		if !allowlist {
			return nil
		}
		return fmt.Errorf("config value at %s must be a mapping or a single value", Sanitize(strings.TrimSuffix(prefix, ".")))
	default:
		return fmt.Errorf("config value at %s must be a mapping or a single value", Sanitize(strings.TrimSuffix(prefix, ".")))
	}
}

// checkConfigValues refuses a config whose folders and files lie outside the host's path roots, or that opens the localhost exception.
func checkConfigValues(cfg map[string]string, roots []string, keyFile string) error {
	if v, ok := cfg["storage.dbPath"]; ok && underRoot(v, roots) == "" {
		return fmt.Errorf("storage.dbPath %s is outside the host's path roots %s", Sanitize(v), strings.Join(roots, " "))
	}
	if v, ok := cfg["systemLog.path"]; ok && underRoot(filepath.Dir(v), roots) == "" {
		return fmt.Errorf("systemLog.path %s is outside the host's path roots %s", Sanitize(v), strings.Join(roots, " "))
	}
	if v, ok := cfg["systemLog.destination"]; ok && v != "file" && v != "syslog" {
		return errors.New("systemLog.destination must be file or syslog")
	}
	if v, ok := cfg["processManagement.pidFilePath"]; ok && !slices.Contains(pidFiles, v) {
		return fmt.Errorf("processManagement.pidFilePath must be one of %s", strings.Join(pidFiles, " "))
	}
	if v, ok := cfg["security.keyFile"]; ok && v != keyFile {
		return fmt.Errorf("security.keyFile must be %s", keyFile)
	}
	if v, ok := cfg[localhostExceptionKey]; ok && v != "false" {
		return fmt.Errorf("%s can only be false", localhostExceptionKey)
	}
	if v, ok := cfg["net.unixDomainSocket.pathPrefix"]; ok && v != "/tmp" && underRoot(v, roots) == "" {
		return errors.New("net.unixDomainSocket.pathPrefix must be /tmp or under the host's path roots")
	}
	return nil
}

// securityChange lists the security-related keys that differ between two configs, and reports
// whether the change only turns authorization and the keyFile on, or the localhost exception off.
func securityChange(before, after map[string]string, keyFile string) ([]string, bool) {
	var changed []string
	tightening := true
	for _, k := range securityKeys {
		b, inBefore := before[k]
		a, inAfter := after[k]
		if b == a && inBefore == inAfter {
			continue
		}
		changed = append(changed, k)
		switch {
		case k == "security.authorization" && !inBefore && a == "enabled":
		case k == "security.keyFile" && !inBefore && a == keyFile:
		case k == localhostExceptionKey && a == "false":
		default:
			tightening = false
		}
	}
	sort.Strings(changed)
	return changed, tightening
}
