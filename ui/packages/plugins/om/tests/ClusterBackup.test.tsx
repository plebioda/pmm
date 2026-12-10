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

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ClusterBackup } from '../src/components/ClusterBackup';
import type { OmPbmSummary } from '../src/types';

const summary = (over: Partial<OmPbmSummary> = {}): OmPbmSummary => ({
  cluster_id: 'c1',
  state: 'read',
  reason: '',
  storage_type: 's3',
  backup_count: 2,
  stale: false,
  ...over,
});

describe('ClusterBackup', () => {
  it('renders nothing for a monitored cluster', () => {
    const { container } = render(<ClusterBackup summary={undefined} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('shows storage, backup count, last backup and PITR on a read cluster', () => {
    render(
      <ClusterBackup
        summary={summary({
          last_backup: { name: 'b-1', type: 'logical', status: 'done' },
          pitr: { configured: true, running: false },
        })}
      />
    );
    const panel = screen.getByTestId('om-cluster-backup');
    expect(panel).toHaveTextContent('s3');
    expect(panel).toHaveTextContent('2');
    expect(panel).toHaveTextContent('b-1 (done)');
    expect(panel).toHaveTextContent('configured');
  });

  it('shows the reason when the cluster is not readable', () => {
    render(
      <ClusterBackup
        summary={summary({
          state: 'unreadable',
          reason: 'no_connection_string',
        })}
      />
    );
    expect(screen.getByTestId('om-cluster-backup')).toHaveTextContent(
      'no_connection_string'
    );
  });

  it('lists a member whose backup agent is not ready', () => {
    render(
      <ClusterBackup
        summary={summary({
          agents: [
            {
              host: 'h1',
              version: '2.17.0',
              role: 'primary',
              ok: true,
              storage_error: false,
            },
            {
              host: 'h2',
              version: '2.17.0',
              role: 'secondary',
              ok: false,
              storage_error: false,
            },
          ],
        })}
      />
    );
    expect(screen.getByTestId('om-cluster-backup')).toHaveTextContent(
      'h2: agent not ready'
    );
  });

  it('lists a member whose backup agent reports a storage error', () => {
    render(
      <ClusterBackup
        summary={summary({
          agents: [
            {
              host: 'h1',
              version: '2.17.0',
              role: 'primary',
              ok: true,
              storage_error: true,
            },
          ],
        })}
      />
    );
    expect(screen.getByTestId('om-cluster-backup')).toHaveTextContent(
      'h1: storage error'
    );
  });
});
