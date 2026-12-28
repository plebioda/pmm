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

import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitForElementToBeRemoved,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { SnackbarProvider } from 'notistack';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PermissionsPage } from '../src/permissions/PermissionsPage';
import { ADMIN_REQUIRED } from '../src/components/AdminAction';
import { asReadOnlyReader } from './auth';
import type { OmInventoryHost } from '../src/types';

const { useOmInventoryHosts, useOmOperations, mutate } = vi.hoisted(() => ({
  useOmInventoryHosts: vi.fn(),
  useOmOperations: vi.fn(),
  mutate: vi.fn(),
}));

vi.mock('../src/inventoryHooks', () => ({
  useOmInventoryHosts,
  useDropHostPermissions: () => ({ mutate, isPending: false }),
}));
vi.mock('../src/operationHooks', () => ({ useOmOperations }));

const STANDING = 'a1b2c3d4e5f60718';
const PERMANENT = '0f1e2d3c4b5a6978';

const permissions = (grants: unknown[], extra = {}) =>
  JSON.stringify({
    state: 'ready',
    version: '0.1.0',
    account: 'pmm-agent',
    elevation: 'sudo',
    helper_sha256: 'ab'.repeat(32),
    ceilings: {
      'mongodb-service': 'pmm',
      'mongodb-config': 'pmm',
      'mongodb-packages': 'host',
      'mongodb-remove': 'off',
    },
    longest: { 'mongodb-config': '24h' },
    path_roots: ['/var/lib/mongo'],
    granted: [],
    grants,
    ...extra,
  });

const standing = {
  id: STANDING,
  groups: ['mongodb-config', 'mongodb-packages'],
  kind: 'for',
  ends: '2026-12-22T14:00:00Z',
  by: 'alice',
};
const permanent = {
  id: PERMANENT,
  groups: ['mongodb-service'],
  kind: 'permanent',
  by: 'bob',
};

const node = (grants: unknown[], extra = {}): OmInventoryHost =>
  ({
    node_id: 'node-1',
    name: 'node01',
    address: '10.0.0.1',
    agent_elevation: 'AGENT_ELEVATION_NONE',
    observed: { 'agent.permissions': permissions(grants, extra) },
  }) as unknown as OmInventoryHost;

const rootNode = {
  node_id: 'node-2',
  name: 'node02',
  agent_elevation: 'AGENT_ELEVATION_ROOT',
  observed: { 'agent.permissions': JSON.stringify({ state: 'absent' }) },
} as unknown as OmInventoryHost;

const pmmServer = {
  node_id: 'pmm-server',
  name: 'pmm-server',
  is_pmm_server_node: true,
  agent_elevation: 'AGENT_ELEVATION_NONE',
  observed: {},
} as unknown as OmInventoryHost;

const page = () => (
  <SnackbarProvider>
    <MemoryRouter>
      <PermissionsPage />
    </MemoryRouter>
  </SnackbarProvider>
);

const show = (hosts: OmInventoryHost[]) => {
  useOmInventoryHosts.mockReturnValue({
    data: hosts,
    isPending: false,
    isError: false,
  });
  return render(page());
};

const rowFor = (name: string) =>
  screen.getByText(name).closest('tr') as HTMLElement;

const dialogClosed = () =>
  waitForElementToBeRemoved(() => screen.queryByRole('dialog'));

const expand = (name: string) =>
  fireEvent.click(
    within(rowFor(name)).getByRole('button', { name: /expand/i })
  );

describe('PermissionsPage', () => {
  beforeEach(() => {
    mutate.mockReset();
    useOmOperations.mockReturnValue({
      data: [
        {
          kind: 'uninstall',
          status: 'awaiting_permissions',
          permission_requests: [
            {
              node_id: 'node-1',
              host: 'node01',
              code: 'Z70P-CTVW',
              missing_groups: ['mongodb-remove'],
            },
          ],
        },
      ],
    });
  });
  afterEach(cleanup);

  it('shows each host against the four groups, and the totals', () => {
    show([node([standing, permanent]), rootNode]);

    const totals = screen.getByTestId('om-permission-totals');
    expect(within(totals).getByText('1 unrestricted host')).toBeInTheDocument();
    expect(within(totals).getByText('1 permanent grant')).toBeInTheDocument();
    expect(
      within(totals).getByText('1 host waiting for approval')
    ).toBeInTheDocument();

    const row = rowFor('node01');
    expect(within(row).getByText('Permanent')).toBeInTheDocument();
    expect(within(row).getAllByText(/^Until /)).toHaveLength(2);
    expect(within(row).getByText('Off')).toBeInTheDocument();
    expect(within(row).getByText('Code Z70P-CTVW')).toBeInTheDocument();
    expect(within(rowFor('node02')).getAllByText('Unrestricted')).toHaveLength(
      4
    );
  });

  it('leaves out PMM Server, and says why a root host needs no helper', () => {
    show([rootNode, pmmServer]);

    expect(screen.queryByText('pmm-server')).toBeNull();
    expand('node02');
    expect(
      screen.getByText(
        /runs as root or can run anything through sudo, so PMM needs no helper/
      )
    ).toBeInTheDocument();
  });

  it('shows the host limits, grants and the approval command when expanded', () => {
    show([node([standing])]);
    expand('node01');

    const detail = screen.getByTestId('om-permissions-detail-node-1');
    expect(
      within(detail).getByText(/Helper 0.1.0 for account pmm-agent/)
    ).toBeInTheDocument();
    expect(within(detail).getByText('24h')).toBeInTheDocument();
    expect(
      within(detail).getByText(/must sit under \/var\/lib\/mongo/)
    ).toBeInTheDocument();
    expect(
      within(detail).getByText(/mongodb-config, mongodb-packages until/)
    ).toBeInTheDocument();
    expect(
      within(detail).getByText('sudo pmm-operations approve Z70P-CTVW')
    ).toBeInTheDocument();
    expect(
      within(detail).getByText(/An uninstall needs mongodb-remove/)
    ).toBeInTheDocument();
  });

  it('shows the host history, and the command for an install the helper does not know', () => {
    show([
      node([], {
        unrecorded: true,
        history: [
          { time: '2026-12-22T10:00:00Z', event: 'use', count: 2 },
          { time: '2026-12-22T09:00:00Z', event: 'grant', by: 'alice' },
        ],
      }),
    ]);
    expand('node01');

    const events = screen.getAllByTestId('om-permissions-event');
    expect(events).toHaveLength(2);
    expect(events[0]).toHaveTextContent('Ran 2 actions');
    expect(events[1]).toHaveTextContent('Granted - by alice');
    expect(screen.getByText('sudo pmm-operations adopt')).toBeInTheDocument();
  });

  it('says so when the host has no history', () => {
    show([node([])]);
    expand('node01');
    expect(
      screen.getByText('The host has recorded nothing yet.')
    ).toBeInTheDocument();
    expect(screen.queryByText('sudo pmm-operations adopt')).toBeNull();
  });

  it('drops one grant only after a confirmation, then shows it pending until the host stops reporting it', async () => {
    const { rerender } = show([node([standing, permanent])]);
    expand('node01');

    fireEvent.click(
      within(screen.getByTestId(`om-grant-${STANDING}`)).getByRole('button', {
        name: 'Drop',
      })
    );
    expect(mutate).not.toHaveBeenCalled();
    const dialog = screen.getByRole('dialog');
    expect(
      within(dialog).getByText(/loses mongodb-config, mongodb-packages/)
    ).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Drop' }));

    expect(mutate).toHaveBeenCalledWith(
      { nodeId: 'node-1', grantId: STANDING, confirmPermanent: false },
      expect.anything()
    );
    act(() => mutate.mock.calls[0][1].onSuccess({ done: true }));
    await dialogClosed();
    expect(await screen.findByText('Dropped on node01.')).toBeInTheDocument();
    expect(
      within(screen.getByTestId(`om-grant-${STANDING}`)).getByText(
        'Drop pending'
      )
    ).toBeInTheDocument();
    expect(
      within(screen.getByTestId(`om-grant-${PERMANENT}`)).getByRole('button', {
        name: 'Drop',
      })
    ).toBeInTheDocument();

    useOmInventoryHosts.mockReturnValue({
      data: [node([permanent])],
      isPending: false,
      isError: false,
    });
    rerender(page());
    expect(screen.queryByTestId(`om-grant-${STANDING}`)).toBeNull();
    expect(screen.queryByText('Drop pending')).toBeNull();
  });

  it('warns before dropping a permanent grant, and drops every grant on Drop all', async () => {
    const { rerender } = show([node([standing, permanent])]);
    expand('node01');

    fireEvent.click(
      within(screen.getByTestId(`om-grant-${PERMANENT}`)).getByRole('button', {
        name: 'Drop',
      })
    );
    expect(
      within(screen.getByRole('dialog')).getByText(
        /permanent grant was made on the host/
      )
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await dialogClosed();

    fireEvent.click(screen.getByRole('button', { name: 'Drop all' }));
    expect(
      within(screen.getByRole('dialog')).getByText(
        /holds a permanent grant made on the host/
      )
    ).toBeInTheDocument();
    fireEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Drop' })
    );
    expect(mutate).toHaveBeenCalledWith(
      { nodeId: 'node-1', all: true, confirmPermanent: true },
      expect.anything()
    );
    act(() => mutate.mock.calls[0][1].onSuccess({ done: false }));
    await dialogClosed();
    expect(
      await screen.findByText('The drop is still running on node01.')
    ).toBeInTheDocument();
    expect(screen.getAllByText('Drop pending')).toHaveLength(2);
    expect(screen.getByRole('button', { name: 'Drop all' })).toBeDisabled();

    const regranted = (grants: unknown[]) => {
      useOmInventoryHosts.mockReturnValue({
        data: [node(grants)],
        isPending: false,
        isError: false,
      });
      rerender(page());
    };
    regranted([]);
    expect(screen.getByText(/Nothing is granted now/)).toBeInTheDocument();
    regranted([standing]);
    expect(screen.queryByText('Drop pending')).toBeNull();
    expect(screen.getByRole('button', { name: 'Drop all' })).toBeEnabled();
  });

  it('confirms a permanent grant only when the drop takes one', async () => {
    show([node([standing])]);
    expand('node01');

    fireEvent.click(screen.getByRole('button', { name: 'Drop all' }));
    expect(
      within(screen.getByRole('dialog')).queryByText(/permanent/)
    ).toBeNull();
    fireEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Drop' })
    );
    expect(mutate).toHaveBeenLastCalledWith(
      { nodeId: 'node-1', all: true, confirmPermanent: false },
      expect.anything()
    );
    act(() => mutate.mock.calls[0][1].onError(new Error('refused')));
    await dialogClosed();
  });

  it('confirms a permanent grant it drops on its own', async () => {
    show([node([standing, permanent])]);
    expand('node01');

    fireEvent.click(
      within(screen.getByTestId(`om-grant-${PERMANENT}`)).getByRole('button', {
        name: 'Drop',
      })
    );
    fireEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Drop' })
    );
    expect(mutate).toHaveBeenLastCalledWith(
      { nodeId: 'node-1', grantId: PERMANENT, confirmPermanent: true },
      expect.anything()
    );
  });

  it('lets a non-admin look but not drop', () => {
    asReadOnlyReader();
    show([node([standing])]);
    expand('node01');

    const drop = within(screen.getByTestId(`om-grant-${STANDING}`)).getByRole(
      'button',
      { name: 'Drop' }
    );
    expect(drop).toBeDisabled();
    expect(screen.getAllByLabelText(ADMIN_REQUIRED).length).toBeGreaterThan(0);
  });
});
