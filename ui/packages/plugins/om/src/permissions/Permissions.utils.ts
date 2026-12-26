/**
 * Copyright (C) 2026 Percona LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

import { needsElevationFix } from '../components/ElevationFix';
import type {
  OmAgentElevation,
  OmInventoryHost,
  OmOperation,
  OmPermissionRequest,
} from '../types';

/** The helper's permission groups, in the order the page shows them. */
export const PERMISSION_GROUPS = [
  'mongodb-service',
  'mongodb-config',
  'mongodb-packages',
  'mongodb-remove',
] as const;

export type PermissionGroup = (typeof PERMISSION_GROUPS)[number];

export const GROUP_LABEL: Record<PermissionGroup, string> = {
  'mongodb-service': 'Service',
  'mongodb-config': 'Config',
  'mongodb-packages': 'Packages',
  'mongodb-remove': 'Remove',
};

/** One grant as the host's helper reports it. */
export interface HelperGrant {
  id: string;
  groups: string[];
  kind: string;
  ends?: string | null;
  operation_id?: string | null;
  created?: string | null;
  by?: string | null;
}

/** One entry of the host's audit history, repeated uses of a grant folded into one. */
export interface HelperEvent {
  time: string;
  event: string;
  by?: string;
  grant_id?: string;
  operation_id?: string;
  action?: string;
  detail?: string;
  count?: number;
  failed?: number;
  kept?: number;
}

/** The `agent.permissions` fact: what the host's helper allows the agent. */
export interface HostPermissions {
  state: 'absent' | 'unanswered' | 'no_policy' | 'refused' | 'ready';
  version?: string;
  account?: string;
  elevation?: string;
  helper_sha256?: string;
  ceilings: Record<string, string>;
  longest: Record<string, string>;
  path_roots: string[];
  granted: string[];
  grants: HelperGrant[];
  /** Whether the host holds a PMM install the helper has no record of. */
  unrecorded: boolean;
  history: HelperEvent[];
  error?: string;
}

/** What one host allows for one group, as one cell of the page shows it. */
export type GroupState =
  | { kind: 'not_reported' }
  | { kind: 'unrestricted' }
  | { kind: 'no_helper' }
  | { kind: 'helper_broken' }
  | { kind: 'off' }
  | { kind: 'grantable'; ceiling: string }
  | { kind: 'once'; operationId: string }
  | { kind: 'until'; ends: string }
  | { kind: 'permanent' };

/** A grant ending within this long counts as ending soon. */
export const ENDING_SOON_MS = 24 * 60 * 60 * 1000;

const UNRESTRICTED: OmAgentElevation[] = [
  'AGENT_ELEVATION_ROOT',
  'AGENT_ELEVATION_SUDO_ALL',
];

/** Reads a host's `agent.permissions` fact, or null when the host has not reported one. */
export function readHostPermissions(
  host: OmInventoryHost
): HostPermissions | null {
  const raw = host.observed?.['agent.permissions'];
  if (typeof raw !== 'string' || raw === '') {
    return null;
  }
  try {
    const parsed = JSON.parse(raw) as Partial<HostPermissions>;
    if (typeof parsed.state !== 'string') {
      return null;
    }
    return {
      ceilings: {},
      longest: {},
      path_roots: [],
      granted: [],
      grants: [],
      unrecorded: false,
      history: [],
      ...parsed,
    } as HostPermissions;
  } catch {
    return null;
  }
}

/** Whether dropping one grant, or every grant when none is named, takes a permanent grant a host admin made. */
export function dropTakesPermanent(
  perms: HostPermissions | null,
  grant: HelperGrant | null
): boolean {
  const selected = grant ? [grant] : (perms?.grants ?? []);
  return selected.some((g) => g.kind === 'permanent');
}

/** Whether the host's Operations helper does its root work, so the agent itself needs no sudo access. */
export function helperReady(host: OmInventoryHost): boolean {
  const perms = readHostPermissions(host);
  return (
    perms?.state === 'ready' &&
    (perms.elevation === 'sudo' || perms.elevation === 'socket')
  );
}

/** Whether the host's agent lacks root access and no helper stands in for it, so the sudo remediation applies. */
export function hostNeedsElevationFix(host: OmInventoryHost): boolean {
  return needsElevationFix(host.agent_elevation) && !helperReady(host);
}

/** Whether the host's agent can already do anything as root, helper or not. */
export function isUnrestricted(host: OmInventoryHost): boolean {
  return UNRESTRICTED.includes(
    host.agent_elevation ?? 'AGENT_ELEVATION_UNSPECIFIED'
  );
}

function grantsFor(perms: HostPermissions, group: string): HelperGrant[] {
  return perms.grants.filter((grant) => grant.groups.includes(group));
}

/** The one state a host's cell shows for a group; the broadest grant wins. */
export function groupState(
  host: OmInventoryHost,
  perms: HostPermissions | null,
  group: PermissionGroup
): GroupState {
  if (isUnrestricted(host)) {
    return { kind: 'unrestricted' };
  }
  if (!perms) {
    return { kind: 'not_reported' };
  }
  if (perms.state === 'absent') {
    return { kind: 'no_helper' };
  }
  if (perms.state !== 'ready') {
    return { kind: 'helper_broken' };
  }
  const grants = grantsFor(perms, group);
  if (grants.some((grant) => grant.kind === 'permanent')) {
    return { kind: 'permanent' };
  }
  const standing = grants
    .filter((grant) => grant.kind !== 'once' && grant.ends)
    .map((grant) => grant.ends as string)
    .sort();
  if (standing.length > 0) {
    return { kind: 'until', ends: standing[standing.length - 1] };
  }
  const once = grants.find((grant) => grant.kind === 'once');
  if (once) {
    return { kind: 'once', operationId: once.operation_id ?? '' };
  }
  const ceiling = perms.ceilings[group] ?? 'off';
  return ceiling === 'off' ? { kind: 'off' } : { kind: 'grantable', ceiling };
}

/** An approval a parked operation waits on, with the kind of operation that asks. */
export type WaitingRequest = OmPermissionRequest & { operation_kind: string };

/** The approvals parked operations wait on, by node. */
export function waitingRequests(
  operations: OmOperation[]
): Map<string, WaitingRequest[]> {
  const byNode = new Map<string, WaitingRequest[]>();
  for (const operation of operations) {
    if (operation.status !== 'awaiting_permissions') {
      continue;
    }
    for (const request of operation.permission_requests ?? []) {
      byNode.set(request.node_id, [
        ...(byNode.get(request.node_id) ?? []),
        { ...request, operation_kind: operation.kind },
      ]);
    }
  }
  return byNode;
}

export interface PermissionTotals {
  unrestricted: number;
  permanent: number;
  endingSoon: number;
  waiting: number;
}

/** The counts on top of the page. */
export function permissionTotals(
  hosts: OmInventoryHost[],
  waiting: Map<string, WaitingRequest[]>,
  now: number
): PermissionTotals {
  const totals = {
    unrestricted: 0,
    permanent: 0,
    endingSoon: 0,
    waiting: waiting.size,
  };
  for (const host of hosts) {
    if (isUnrestricted(host)) {
      totals.unrestricted += 1;
    }
    for (const grant of readHostPermissions(host)?.grants ?? []) {
      if (grant.kind === 'permanent') {
        totals.permanent += 1;
      } else if (grant.ends && Date.parse(grant.ends) - now < ENDING_SOON_MS) {
        totals.endingSoon += 1;
      }
    }
  }
  return totals;
}

const EVENT_LABEL: Record<string, string> = {
  approve: 'Plan approved',
  grant: 'Granted',
  drop: 'Dropped',
  expire: 'Grant ended',
  setup: 'Helper set up',
  teardown: 'Helper closed',
  adopt: 'Install recorded',
  ceiling: 'Ceiling changed',
  longest: 'Longest grant changed',
  'default-length': 'Default length changed',
  paths: 'Allowed folders changed',
  refused: 'Refused',
};

/** One history entry as a sentence: what happened, how often, to what and by whom. */
export function historyLine(event: HelperEvent): string {
  const count = event.count ?? 1;
  const times = `${count} ${count === 1 ? 'action' : 'actions'}`;
  const what =
    event.event === 'use'
      ? [
          `Ran ${times}`,
          event.failed && `${event.failed} failed`,
          event.kept &&
            `${event.kept} ${event.kept === 1 ? 'folder' : 'folders'} kept`,
        ]
          .filter(Boolean)
          .join(', ')
      : `${EVENT_LABEL[event.event] ?? event.event}${count > 1 ? ` ${count} times` : ''}`;
  const subject = [
    event.action,
    event.detail,
    event.operation_id && `operation ${event.operation_id}`,
  ].filter(Boolean);
  return [
    what,
    subject.length > 0 ? `: ${subject.join(', ')}` : '',
    event.by ? ` - by ${event.by}` : '',
  ].join('');
}

/** What a host admin runs so the helper knows an install made before it was set up. */
export const ADOPT_COMMAND = 'sudo pmm-operations adopt';

/** The standing grant a host admin runs so installs on the host go ahead for a while. */
export const STANDING_GRANT_COMMAND =
  'sudo pmm-operations grant install --for 4h';
