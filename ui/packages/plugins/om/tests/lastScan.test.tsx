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

import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderHook, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { useLastScanFinishedAt } from '../src/inventoryHooks';

const { request } = vi.hoisted(() => ({ request: vi.fn() }));

vi.mock('../src/api', async () => ({
  ...(await vi.importActual<typeof import('../src/api')>('../src/api')),
  request,
}));

const END = '2026-12-28T20:09:13Z';

const client = new QueryClient();

const wrapper = ({ children }: { children: ReactNode }) => (
  <QueryClientProvider client={client}>{children}</QueryClientProvider>
);

it('finds the last full scan behind many scans of single clusters', async () => {
  const scoped = { scope: ['node01'], status: 'RUN_STATUS_SUCCESS' };
  const runs = [
    ...Array.from({ length: 65 }, () => ({ ...scoped, end_time: END })),
    { scope: [], status: 'RUN_STATUS_SUCCESS', end_time: END },
  ];
  request.mockImplementation((path: string) => {
    const limit = Number(/limit=(\d+)/.exec(path)?.[1]);
    return Promise.resolve({ runs: runs.slice(0, limit) });
  });

  const { result } = renderHook(useLastScanFinishedAt, { wrapper });

  await waitFor(() => expect(result.current.status).toBe('ready'));
  expect(result.current.finishedAt).toBe(END);
  expect(result.current.truncated).toBe(false);
});
