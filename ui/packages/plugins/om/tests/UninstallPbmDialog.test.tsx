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
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { UninstallPbmDialog } from '../src/components/UninstallPbmDialog';
import type { OmGetOperationResponse } from '../src/types';

const {
  useTriggerUninstallPbm,
  useOmOperation,
  useConfirmOperation,
  useCancelOperation,
  useResumeOperation,
  useAbandonOperation,
} = vi.hoisted(() => ({
  useTriggerUninstallPbm: vi.fn(),
  useOmOperation: vi.fn(),
  useConfirmOperation: vi.fn(),
  useCancelOperation: vi.fn(),
  useResumeOperation: vi.fn(),
  useAbandonOperation: vi.fn(),
}));

const { useOmInventoryHosts } = vi.hoisted(() => ({
  useOmInventoryHosts: vi.fn(),
}));

vi.mock('../src/operationHooks', async () => ({
  ...(await vi.importActual<typeof import('../src/operationHooks')>(
    '../src/operationHooks'
  )),
  useTriggerUninstallPbm,
  useOmOperation,
  useConfirmOperation,
  useCancelOperation,
  useResumeOperation,
  useAbandonOperation,
}));

vi.mock('../src/pbmHooks', async () => ({
  ...(await vi.importActual<typeof import('../src/pbmHooks')>(
    '../src/pbmHooks'
  )),
  useRefreshPbmAfterOperation: vi.fn(),
}));

vi.mock('../src/inventoryHooks', async () => ({
  ...(await vi.importActual<typeof import('../src/inventoryHooks')>(
    '../src/inventoryHooks'
  )),
  useOmInventoryHosts,
}));

const triggerMutate = vi.fn();
const confirmMutate = vi.fn();
const cancelMutate = vi.fn();
const resumeMutate = vi.fn();
const abandonMutate = vi.fn();

const operation = (
  overrides: Partial<OmGetOperationResponse['operation']> = {}
): OmGetOperationResponse => ({
  operation: {
    id: 'op-1',
    kind: 'pbm.uninstall',
    kind_version: 1,
    cluster_id: 'cluster-1',
    status: 'awaiting_confirmation',
    version: 4,
    params_revision: 1,
    trigger: 'user',
    created_at: '2026-12-21T10:00:00Z',
    residual_hosts: [],
    ...overrides,
  },
  steps: [],
});

const mutation = (mutate: ReturnType<typeof vi.fn>) => ({
  mutate,
  isPending: false,
  isError: false,
  error: null,
});

beforeEach(() => {
  triggerMutate.mockImplementation((_clusterId, opts) =>
    opts?.onSuccess?.({ operation_id: 'op-1' })
  );
  useTriggerUninstallPbm.mockReturnValue(mutation(triggerMutate));
  useOmOperation.mockReturnValue({ data: operation() });
  useConfirmOperation.mockReturnValue(mutation(confirmMutate));
  useCancelOperation.mockReturnValue(mutation(cancelMutate));
  useResumeOperation.mockReturnValue(mutation(resumeMutate));
  useAbandonOperation.mockReturnValue(mutation(abandonMutate));
  useOmInventoryHosts.mockReturnValue({ data: [] });
});

afterEach(() => {
  vi.clearAllMocks();
});

const onClose = vi.fn();

const open = () =>
  render(
    <UninstallPbmDialog
      clusterId="cluster-1"
      clusterName="rs-prod"
      onClose={onClose}
    />
  );

describe('UninstallPbmDialog', () => {
  it('triggers the uninstall once on open', () => {
    open();
    expect(triggerMutate).toHaveBeenCalledTimes(1);
    expect(triggerMutate).toHaveBeenCalledWith('cluster-1', expect.anything());
  });

  it('states what the uninstall removes and confirms with the version', () => {
    open();
    expect(screen.getByRole('dialog')).toHaveTextContent(
      /drops the om_pbm database user/i
    );
    expect(
      screen.getByText(/Backups already in storage are not deleted/i)
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Uninstall PBM' }));
    expect(confirmMutate).toHaveBeenCalledWith({
      operationId: 'op-1',
      version: 4,
    });
  });

  it('shows progress while it runs and offers no confirm', () => {
    useOmOperation.mockReturnValue({ data: operation({ status: 'running' }) });
    open();
    expect(screen.getByText(/Removing Percona Backup/i)).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Uninstall PBM' })
    ).not.toBeInTheDocument();
  });

  it('reports the agent removed on success', () => {
    useOmOperation.mockReturnValue({
      data: operation({ status: 'succeeded' }),
    });
    open();
    expect(screen.getByText(/is removed from rs-prod/i)).toBeInTheDocument();
  });

  it('shows the sudoers fix when the check blocks on elevation, and re-checks', () => {
    useOmOperation.mockReturnValue({
      data: operation({ status: 'failed', error_code: 'agent_sudo_limited' }),
    });
    open();
    expect(screen.getByText(/cannot become root/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Re-check$/i }));
    expect(resumeMutate).toHaveBeenCalledWith(
      { operationId: 'op-1', version: 4 },
      expect.anything()
    );
  });

  it('resumes a failed uninstall with the current version', () => {
    useOmOperation.mockReturnValue({ data: operation({ status: 'failed' }) });
    open();
    fireEvent.click(screen.getByRole('button', { name: /^Resume$/i }));
    expect(resumeMutate).toHaveBeenCalledWith({
      operationId: 'op-1',
      version: 4,
    });
  });

  it('names the member and the cause a failed step reported', () => {
    useOmOperation.mockReturnValue({
      data: operation({
        status: 'failed',
        error_code: 'failed',
        error_detail: 'the step ended without reporting an outcome',
        error_member_host: 'pmm-client-node01',
      }),
    });
    open();
    expect(screen.getByText(/did not finish/i)).toBeInTheDocument();
    expect(screen.getByTestId('om-pbm-failure-cause')).toHaveTextContent(
      'Failed on pmm-client-node01: the step ended without reporting an outcome'
    );
  });

  it('cancels an uninstall still awaiting confirmation when dismissed', () => {
    open();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));
    expect(cancelMutate).toHaveBeenCalledWith(
      { operationId: 'op-1', version: 4 },
      expect.anything()
    );
  });

  it('does not cancel a running uninstall on dismiss', () => {
    useOmOperation.mockReturnValue({ data: operation({ status: 'running' }) });
    open();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/i }));
    expect(cancelMutate).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();
  });
});
