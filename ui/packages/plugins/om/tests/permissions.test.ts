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

import { describe, expect, it } from 'vitest';
import { permissionDropBody } from '../src/inventoryHooks';
import {
  dropTakesPermanent,
  groupState,
  historyLine,
  permissionTotals,
  hostNeedsElevationFix,
  readHostPermissions,
  waitingRequests,
  type HostPermissions,
} from '../src/permissions/Permissions.utils';
import type { OmInventoryHost, OmOperation } from '../src/types';

const NOW = Date.parse('2026-12-22T10:00:00Z');

const facts = (perms: Partial<HostPermissions>) =>
  JSON.stringify({ state: 'ready', ceilings: {}, grants: [], ...perms });

const host = (overrides: Partial<OmInventoryHost> = {}): OmInventoryHost =>
  ({
    node_id: 'node-1',
    name: 'node01',
    agent_elevation: 'AGENT_ELEVATION_NONE',
    observed: {},
    ...overrides,
  }) as OmInventoryHost;

const withPerms = (perms: Partial<HostPermissions>) =>
  host({ observed: { 'agent.permissions': facts(perms) } });

const stateOf = (h: OmInventoryHost, group = 'mongodb-config' as const) =>
  groupState(h, readHostPermissions(h), group);

describe('hostNeedsElevationFix', () => {
  it('asks for sudo access only where no ready helper does the root work', () => {
    expect(hostNeedsElevationFix(host())).toBe(true);
    expect(hostNeedsElevationFix(withPerms({ elevation: 'sudo' }))).toBe(false);
    expect(hostNeedsElevationFix(withPerms({ elevation: 'socket' }))).toBe(
      false
    );
    expect(
      hostNeedsElevationFix(
        withPerms({ state: 'no_policy', elevation: 'sudo' })
      )
    ).toBe(true);
    expect(
      hostNeedsElevationFix(host({ agent_elevation: 'AGENT_ELEVATION_ROOT' }))
    ).toBe(false);
  });
});

describe('groupState', () => {
  it('calls an agent that can already run anything unrestricted, helper or not', () => {
    expect(stateOf(host({ agent_elevation: 'AGENT_ELEVATION_ROOT' }))).toEqual({
      kind: 'unrestricted',
    });
    expect(
      stateOf(host({ agent_elevation: 'AGENT_ELEVATION_SUDO_ALL' })).kind
    ).toBe('unrestricted');
  });

  it('tells a host never scanned from one without a helper or with a broken one', () => {
    expect(stateOf(host()).kind).toBe('not_reported');
    expect(
      stateOf(host({ observed: { 'agent.permissions': 'not json' } })).kind
    ).toBe('not_reported');
    expect(stateOf(withPerms({ state: 'absent' })).kind).toBe('no_helper');
    expect(stateOf(withPerms({ state: 'no_policy' })).kind).toBe(
      'helper_broken'
    );
  });

  it('shows the host ceiling when nothing is granted', () => {
    expect(stateOf(withPerms({ ceilings: {} })).kind).toBe('off');
    expect(
      stateOf(withPerms({ ceilings: { 'mongodb-config': 'host' } }))
    ).toEqual({ kind: 'grantable', ceiling: 'host' });
  });

  it('shows the broadest grant: permanent over a time limit over one operation', () => {
    const once = {
      id: 'a'.repeat(16),
      groups: ['mongodb-config'],
      kind: 'once',
      operation_id: 'op-1',
    };
    const early = {
      id: 'b'.repeat(16),
      groups: ['mongodb-config'],
      kind: 'for',
      ends: '2026-12-22T12:00:00Z',
    };
    const late = { ...early, id: 'c'.repeat(16), ends: '2026-12-22T14:00:00Z' };
    const permanent = {
      id: 'd'.repeat(16),
      groups: ['mongodb-config'],
      kind: 'permanent',
    };

    expect(stateOf(withPerms({ grants: [once] }))).toEqual({
      kind: 'once',
      operationId: 'op-1',
    });
    expect(stateOf(withPerms({ grants: [once, late, early] }))).toEqual({
      kind: 'until',
      ends: '2026-12-22T14:00:00Z',
    });
    expect(stateOf(withPerms({ grants: [once, early, permanent] })).kind).toBe(
      'permanent'
    );
    expect(
      stateOf(withPerms({ grants: [permanent] }), 'mongodb-remove' as never)
        .kind
    ).toBe('off');
  });
});

describe('permissionTotals', () => {
  it('counts unrestricted hosts, permanent grants, grants ending within a day and hosts waiting', () => {
    const hosts = [
      host({ node_id: 'root', agent_elevation: 'AGENT_ELEVATION_ROOT' }),
      withPerms({
        grants: [
          {
            id: '1'.repeat(16),
            groups: ['mongodb-service'],
            kind: 'permanent',
          },
          {
            id: '2'.repeat(16),
            groups: ['mongodb-config'],
            kind: 'for',
            ends: '2026-12-22T12:00:00Z',
          },
          {
            id: '3'.repeat(16),
            groups: ['mongodb-config'],
            kind: 'for',
            ends: '2026-12-25T12:00:00Z',
          },
        ],
      }),
    ];
    const waiting = waitingRequests([
      {
        kind: 'uninstall',
        status: 'awaiting_permissions',
        permission_requests: [
          { node_id: 'node-1', host: 'node01', code: 'AAAA-BBBB' },
        ],
      },
      {
        status: 'running',
        permission_requests: [
          { node_id: 'node-2', host: 'node02', code: 'CCCC-DDDD' },
        ],
      },
    ] as unknown as OmOperation[]);

    expect(permissionTotals(hosts, waiting, NOW)).toEqual({
      unrestricted: 1,
      permanent: 1,
      endingSoon: 1,
      waiting: 1,
    });
    expect([...waiting.keys()]).toEqual(['node-1']);
    expect(waiting.get('node-1')?.[0].operation_kind).toBe('uninstall');
  });
});

describe('dropping a permanent grant', () => {
  const grant = (id: string, kind: string) => ({
    id,
    groups: ['mongodb-service'],
    kind,
  });
  const perms = {
    state: 'ready',
    ceilings: {},
    longest: {},
    path_roots: [],
    granted: [],
    grants: [grant('a', 'for'), grant('b', 'permanent')],
    unrecorded: false,
    history: [],
  } as HostPermissions;

  it('knows which drops take a permanent grant', () => {
    expect(dropTakesPermanent(perms, null)).toBe(true);
    expect(dropTakesPermanent(perms, perms.grants[1])).toBe(true);
    expect(dropTakesPermanent(perms, perms.grants[0])).toBe(false);
    expect(
      dropTakesPermanent({ ...perms, grants: [grant('a', 'for')] }, null)
    ).toBe(false);
    expect(dropTakesPermanent(null, null)).toBe(false);
  });

  it('sends the confirmation only when the admin gave it', () => {
    expect(
      permissionDropBody({ nodeId: 'n', all: true, confirmPermanent: true })
    ).toEqual({ all: true, confirm_permanent: true });
    expect(
      permissionDropBody({ nodeId: 'n', grantId: 'a', confirmPermanent: false })
    ).toEqual({ grant_id: 'a' });
  });
});

describe('historyLine', () => {
  const at = { time: '2026-12-22T10:00:00Z' };

  it('says what a grant was used for, and how often it failed', () => {
    expect(
      historyLine({
        ...at,
        event: 'use',
        operation_id: 'op-1',
        count: 7,
        failed: 1,
      })
    ).toBe('Ran 7 actions, 1 failed: operation op-1');
    expect(historyLine({ ...at, event: 'use', count: 1 })).toBe('Ran 1 action');
  });

  it('counts folders the helper kept apart from failures', () => {
    expect(historyLine({ ...at, event: 'use', count: 8, kept: 1 })).toBe(
      'Ran 8 actions, 1 folder kept'
    );
    expect(
      historyLine({ ...at, event: 'use', count: 8, failed: 1, kept: 2 })
    ).toBe('Ran 8 actions, 1 failed, 2 folders kept');
  });

  it('names who did it and what was refused', () => {
    expect(
      historyLine({ ...at, event: 'drop', grant_id: 'a', by: 'pmm:alice' })
    ).toBe('Dropped - by pmm:alice');
    expect(
      historyLine({
        ...at,
        event: 'refused',
        action: 'remove.data',
        detail: 'no grant',
        count: 3,
        by: 'pmm-agent',
      })
    ).toBe('Refused 3 times: remove.data, no grant - by pmm-agent');
  });

  it('shows an event it does not know by its own name', () => {
    expect(historyLine({ ...at, event: 'rotated' })).toBe('rotated');
  });
});
