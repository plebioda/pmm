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

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { OmOperation } from '../types';
import { PermissionsNeeded } from './PermissionsNeeded';
import { PmmTheme } from '../../tests/testUtils';

const { mutate } = vi.hoisted(() => ({ mutate: vi.fn() }));

vi.mock('../operationHooks', () => ({
  useResumeOperation: () => ({ mutate, isPending: false, error: null }),
}));
vi.mock('@pmm-extensions/api', () => ({
  useAuth: () => ({ canMutate: true }),
}));

const operation = {
  id: 'op-1',
  kind: 'install',
  status: 'awaiting_permissions',
  version: 4,
  permission_requests: [
    {
      node_id: 'node-2',
      host: 'pmm-client-node02',
      code: '7Q4M-2KXD',
      missing_groups: ['mongodb-packages', 'mongodb-config'],
      expires_at: '2026-12-21T14:00:00Z',
    },
  ],
} as unknown as OmOperation;

describe('PermissionsNeeded', () => {
  afterEach(cleanup);

  it('shows each host the command that approves this install, and a standing grant', () => {
    render(<PermissionsNeeded operation={operation} />, { wrapper: PmmTheme });

    expect(
      screen.getByText(
        /pmm-client-node02 - needs mongodb-packages, mongodb-config/
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText('sudo pmm-operations approve 7Q4M-2KXD')
    ).toBeInTheDocument();
    expect(
      screen.getByText('sudo pmm-operations grant install --for 4h')
    ).toBeInTheDocument();
  });

  it('asks to approve an uninstall once, with no standing grant', () => {
    render(
      <PermissionsNeeded operation={{ ...operation, kind: 'uninstall' }} />,
      { wrapper: PmmTheme }
    );

    expect(screen.getByText(/Nothing has been removed/)).toBeInTheDocument();
    expect(screen.getByText(/Approve this uninstall only/)).toBeInTheDocument();
    expect(
      screen.getByText('sudo pmm-operations approve 7Q4M-2KXD')
    ).toBeInTheDocument();
    expect(screen.queryByText(/pmm-operations grant/)).not.toBeInTheDocument();
  });

  it('re-checks the operation at the version it shows', () => {
    render(<PermissionsNeeded operation={operation} />, { wrapper: PmmTheme });

    fireEvent.click(screen.getByRole('button', { name: 'Re-check' }));

    expect(mutate).toHaveBeenCalledWith({ operationId: 'op-1', version: 4 });
  });
});
