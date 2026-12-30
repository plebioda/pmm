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
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import type { ReactNode } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { OmServiceStatus, OmTopologyResponse } from '../types';
import type {
  ClusterHistory,
  ClusterMetrics,
  ClusterWorkload,
  MetricsStatus,
} from './ClusterDetails.types';
import {
  cluster,
  inventoryService,
  replicaSetCluster,
  service,
  shardedCluster,
  topology,
} from '../../tests/fixtures';
import { asReadOnlyReader } from '../../tests/auth';
import { LocationProbe, PmmTheme } from '../../tests/testUtils';
import { primitives } from '@percona/peak-ui';
import { ClusterDetailsPage } from './ClusterDetailsPage';

const {
  useOmTopology,
  useClusterMetrics,
  useClusterAlerts,
  useClusterRecommendations,
  useClusterTrends,
  useOmInventoryServices,
} = vi.hoisted(() => ({
  useOmInventoryServices: vi.fn(),
  useOmTopology: vi.fn(),
  useClusterMetrics: vi.fn(),
  useClusterAlerts: vi.fn(),
  useClusterRecommendations: vi.fn(),
  useClusterTrends: vi.fn(),
}));

vi.mock('../topologyHooks', () => ({ useOmTopology }));
vi.mock('./useClusterMetrics', () => ({ useClusterMetrics }));
vi.mock('./useClusterTrends', () => ({ useClusterTrends }));
vi.mock('./useClusterAttention', () => ({
  useClusterAlerts,
  useClusterRecommendations,
}));
vi.mock('../inventoryHooks', () => ({
  useLastScanFinishedAt: () => ({ status: 'ready', finishedAt: null }),
  useOmBootstrapRuns: () => ({ data: [] }),
  useOmInventoryRuns: () => ({ data: [] }),
  useOmInventoryServices,
}));
const { operations } = vi.hoisted(() => ({
  operations: { current: [] as unknown[] },
}));

vi.mock('../operationHooks', async (importActual) => ({
  ...(await importActual<typeof import('../operationHooks')>()),
  useOmOperations: () => ({ data: operations.current }),
}));

vi.mock('../restoreHooks', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useRestore: () => ({ restore: undefined }),
}));

// The card's menu and recent backups open these; their own tests cover them.
const namedDialog = (name: string) => () => (
  <div role="dialog" aria-label={name} />
);
vi.mock('../components/BackupsDialog', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  BackupsDialog: ({ clusterName }: { clusterName: string | null }) =>
    namedDialog(`Backups of ${clusterName}`)(),
}));
vi.mock('../components/BackupSettingsDialog', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  BackupSettingsDialog: ({ clusterName }: { clusterName: string | null }) =>
    namedDialog(`Backup settings of ${clusterName}`)(),
}));
vi.mock('../components/AllowWritesDialog', () => ({
  AllowWritesDialog: ({ clusterName }: { clusterName: string | null }) =>
    namedDialog(`Allow writes on ${clusterName}`)(),
}));
vi.mock('../components/MarkRepairedDialog', () => ({
  MarkRepairedDialog: ({ clusterName }: { clusterName: string | null }) =>
    namedDialog(`Mark ${clusterName} as repaired`)(),
}));
vi.mock('../components/RestoreDialog', () => ({
  RestoreDialog: ({
    clusterName,
    backup,
  }: {
    clusterName: string | null;
    backup?: { name: string } | null;
  }) => namedDialog(`Restore ${backup?.name ?? 'last'} on ${clusterName}`)(),
}));

const { pbmSummaries, pbmFailed } = vi.hoisted(() => ({
  pbmSummaries: { current: [] as unknown[] },
  pbmFailed: { current: false },
}));

vi.mock('../pbmHooks', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useClusterPbmSummaries: () => ({
    data: pbmSummaries.current,
    isError: pbmFailed.current,
  }),
}));

const { clusterBackups, useClusterBackups } = vi.hoisted(() => ({
  clusterBackups: { current: [] as unknown[] },
  useClusterBackups: vi.fn(),
}));

vi.mock('../backupHooks', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useClusterBackups,
}));

const { backupSchedule, backupPolicies } = vi.hoisted(() => ({
  backupSchedule: { current: undefined as unknown },
  backupPolicies: { current: undefined as unknown },
}));

// The policy choice writes through its own hooks; its tests are in ClusterPolicyChoice.test.tsx.
vi.mock('./components/cluster-backup/ClusterPolicyChoice', () => ({
  ClusterPolicyChoice: ({ children }: { children: ReactNode }) => children,
}));

vi.mock('../backupPolicyHooks', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useBackupSchedule: () => ({ data: backupSchedule.current, isError: false }),
  useBackupPolicies: () => ({ data: backupPolicies.current }),
}));

const { viewerSettings, adminSettings } = vi.hoisted(() => ({
  viewerSettings: { current: undefined as unknown[] | undefined },
  adminSettings: { current: undefined as unknown[] | undefined },
}));

// Back up now and the storage read the settings; they stay pending unless a test sets them.
vi.mock('../settingsHooks', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useOmSettings: (_scope: unknown, { enabled = true } = {}) =>
    enabled && viewerSettings.current
      ? { data: viewerSettings.current, isPending: false, isError: false }
      : { isPending: true, isError: false },
  useOmAdminSettings: (_scope: unknown, { enabled }: { enabled: boolean }) =>
    enabled && adminSettings.current
      ? { data: adminSettings.current, isPending: false, isError: false }
      : { isPending: true, isError: false },
}));

// A stand-in for the configure dialog, which would read the server.
vi.mock('../components/ConfigurePbmDialog', () => ({
  ConfigurePbmDialog: ({
    clusterName,
    onClose,
  }: {
    clusterName: string | null;
    onClose: () => void;
  }) => (
    <div role="dialog" aria-label={`Configure PBM on ${clusterName}`}>
      <button onClick={onClose}>Close</button>
    </div>
  ),
  ConfigurePbmProgress: () => null,
}));

// A stand-in for the install dialog, which would start an install.
vi.mock('../components/InstallPbmDialog', () => ({
  InstallPbmDialog: ({ clusterName }: { clusterName: string | null }) => (
    <div role="dialog" aria-label={`Install PBM on ${clusterName}`} />
  ),
}));

const loaded = (data: OmTopologyResponse) =>
  useOmTopology.mockReturnValue({
    data,
    isPending: false,
    isError: false,
    error: null,
    dataUpdatedAt: 0,
  });

const withMetrics = (
  data: ClusterMetrics | undefined,
  rest: { status?: MetricsStatus; error?: Error | null } = {}
) =>
  useClusterMetrics.mockReturnValue({
    data,
    status: 'ready',
    error: null,
    ...rest,
  });

const tile = (title: string) =>
  screen
    .getAllByTestId('om-glance-tile')
    .find((element) => element.textContent?.includes(title)) as HTMLElement;

const withTrends = ({
  history,
  workload,
  historyError = null,
  workloadError = null,
  workloadStatus = workloadError ? 'unavailable' : 'ready',
}: {
  history?: ClusterHistory;
  workload?: ClusterWorkload;
  historyError?: Error | null;
  workloadError?: Error | null;
  workloadStatus?: MetricsStatus;
} = {}) =>
  useClusterTrends.mockReturnValue({
    history: {
      data: history,
      status: historyError ? 'unavailable' : 'ready',
      error: historyError,
      fetchedAt: Date.UTC(2026, 11, 14),
    },
    workload: {
      data: workload,
      status: workloadStatus,
      error: workloadError,
    },
  });

const readings = (): ClusterMetrics => ({
  members: {
    'rpt-1-id': {
      opsPerSecond: 3100,
      errorRatio: 0.0005,
      connections: 340,
      diskFreeBytes: 180 * 1024 ** 3,
    },
    'rpt-3-id': { diskFreeBytes: 61 * 1024 ** 3, diskDaysLeft: 26.4 },
  },
  region: 'eu-central-1',
  fcv: 6,
  writeLatencyMs: 31.2,
  writeLatencyBaselineMs: 18,
  writesIdle: false,
  lastBackupAt: null,
  pitrEnabled: true,
});

/** The replica set with its third member in this status. */
const withThirdMember = (status: OmServiceStatus) =>
  loaded(
    topology([
      {
        env_name: 'production',
        clusters: [
          replicaSetCluster({
            id: 'rs-id',
            services: replicaSetCluster().services.map((member, index) =>
              index === 2 ? { ...member, status } : member
            ),
          }),
        ],
      },
    ])
  );

const estate = () =>
  topology([
    {
      env_name: 'production',
      clusters: [
        replicaSetCluster({ id: 'rs-id' }),
        shardedCluster({ id: 'sharded-id' }),
        cluster({
          id: 'solo-id',
          name: 'solo',
          type: 'CLUSTER_TYPE_STANDALONE',
          services: [service({ service_name: 'solo-1', endpoint: 'solo:1' })],
        }),
      ],
    },
  ]);

const page = (clusterId: string) => (
  <MemoryRouter initialEntries={[`/operations/clusters/${clusterId}`]}>
    <Routes>
      <Route
        path="/operations/clusters/:clusterId"
        element={
          <>
            <ClusterDetailsPage />
            <LocationProbe />
          </>
        }
      />
      <Route path="*" element={<LocationProbe />} />
    </Routes>
  </MemoryRouter>
);

const renderPage = (clusterId: string) =>
  render(page(clusterId), { wrapper: PmmTheme });

const memberRows = () =>
  within(screen.getByTestId('om-members-section'))
    .getAllByRole('row')
    .filter((row) => within(row).queryByTestId('om-service-status'));

describe('ClusterDetailsPage', () => {
  beforeEach(() => {
    loaded(estate());
    pbmSummaries.current = [];
    pbmFailed.current = false;
    clusterBackups.current = [];
    backupSchedule.current = undefined;
    backupPolicies.current = undefined;
    operations.current = [];
    viewerSettings.current = undefined;
    adminSettings.current = undefined;
    useClusterBackups.mockImplementation(() => ({
      data: { backups: clusterBackups.current, total_items: 0, total_pages: 0 },
      isPending: false,
      isError: false,
    }));
    withMetrics(readings());
    withTrends();
    useOmInventoryServices.mockReturnValue({ data: [] });
    useClusterAlerts.mockReturnValue({
      data: [],
      isPending: false,
      error: null,
    });
    useClusterRecommendations.mockReturnValue({
      data: [],
      isPending: false,
      forbidden: false,
      error: null,
    });
  });

  it('shows progress while the snapshot loads', () => {
    useOmTopology.mockReturnValue({ isPending: true });
    renderPage('rs-id');

    expect(screen.getByRole('progressbar')).toBeInTheDocument();
  });

  it('says why when the snapshot cannot be read', () => {
    useOmTopology.mockReturnValue({
      isPending: false,
      isError: true,
      error: new Error('boom'),
    });
    renderPage('rs-id');

    expect(screen.getByText('Could not load the cluster')).toBeInTheDocument();
    expect(screen.getByText('boom')).toBeInTheDocument();
  });

  it('leads back to Fleet for an id no cluster has', () => {
    renderPage('gone');

    expect(screen.getByText('Cluster not found')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to Fleet' })).toHaveAttribute(
      'href',
      '/operations'
    );
  });

  it('heads a replica set with its name, health and facts', () => {
    renderPage('rs-id');

    expect(
      screen.getByRole('heading', { level: 1, name: 'reporting' })
    ).toBeInTheDocument();
    expect(screen.getByTestId('om-cluster-health')).toHaveTextContent(
      'Healthy'
    );
    const chips = screen.getByTestId('om-cluster-chips');
    expect(chips).toHaveTextContent('Replica setrs-reporting');
    expect(chips).toHaveTextContent('3 members');
    expect(chips).toHaveTextContent('7.0.39-21');
    expect(chips).toHaveTextContent('production');
  });

  it('counts a sharded cluster’s shards beside its members', () => {
    renderPage('sharded-id');

    expect(screen.getByTestId('om-cluster-chips')).toHaveTextContent(
      '2 shards5 members'
    );
  });

  it('leads back through Operations and Fleet to the cluster switcher', () => {
    renderPage('rs-id');

    const crumbs = within(screen.getByTestId('om-breadcrumbs'));
    expect(
      crumbs.getAllByRole('link').map((link) => link.getAttribute('href'))
    ).toEqual(['/operations', '/operations']);
    expect(crumbs.getByRole('link', { name: 'Fleet' })).toBeVisible();
    expect(
      crumbs.getByRole('button', { name: 'Switch cluster' })
    ).toBeVisible();
  });

  it('links to the cluster’s monitoring dashboard', () => {
    renderPage('rs-id');

    expect(
      screen.getByRole('link', { name: 'Monitoring dashboard' })
    ).toHaveAttribute(
      'href',
      '/graph/d/mongodb-replicaset-summary/mongodb-replset-summary?var-environment=production&var-cluster=reporting&var-rs_nm=rs-reporting'
    );
  });

  it('offers the connection string to copy', () => {
    renderPage('rs-id');

    expect(screen.getByTestId('om-connection-string-value')).toHaveTextContent(
      'mongodb://rpt-1.eu:27017,rpt-3.eu:27017,rpt-2.eu:27017/?replicaSet=rs-reporting'
    );
    expect(
      within(screen.getByTestId('om-connection-string')).getByRole('button', {
        name: /copy/i,
      })
    ).toBeInTheDocument();
  });

  describe('switcher', () => {
    const open = () =>
      fireEvent.click(screen.getByRole('button', { name: 'Switch cluster' }));

    it('lists every cluster by name and marks the current one', () => {
      renderPage('rs-id');
      open();

      const items = screen.getAllByRole('menuitem');
      expect(items.map((item) => item.textContent)).toEqual([
        'HealthyordersSharded · production',
        'HealthyreportingReplica set · production',
        'HealthysoloStandalone · production',
      ]);
      expect(items[1]).toHaveClass('Mui-selected');
    });

    it('narrows the list as the reader types', () => {
      renderPage('rs-id');
      open();
      fireEvent.change(
        screen.getByRole('textbox', { name: 'Find a cluster' }),
        {
          target: { value: 'ORD' },
        }
      );

      expect(screen.getAllByRole('menuitem')).toHaveLength(1);
      fireEvent.change(
        screen.getByRole('textbox', { name: 'Find a cluster' }),
        {
          target: { value: 'nothing' },
        }
      );
      expect(screen.getByText('No clusters match')).toBeInTheDocument();
    });

    it('opens the picked cluster', () => {
      renderPage('rs-id');
      open();
      fireEvent.click(screen.getByRole('menuitem', { name: /orders/ }));

      expect(screen.getByTestId('location')).toHaveTextContent(
        '/operations/clusters/sharded-id'
      );
    });
  });

  describe('members', () => {
    it('sums up how many are reachable', () => {
      renderPage('rs-id');

      expect(screen.getByTestId('om-members-reachable')).toHaveTextContent(
        '3 / 3 reachable'
      );
      expect(screen.getByText('all healthy')).toBeInTheDocument();
    });

    it('lists the primary first, with its role and no lag of its own', () => {
      renderPage('rs-id');

      const rows = memberRows();
      expect(rows.map((row) => row.textContent)).toEqual([
        expect.stringContaining('rpt-1.eu'),
        expect.stringContaining('rpt-2.eu'),
        expect.stringContaining('rpt-3.eu'),
      ]);
      expect(rows[0]).toHaveTextContent('Primary');
      expect(rows[1]).toHaveTextContent('Secondary');
      expect(within(rows[2]).getByTestId('om-threshold-error')).toBeVisible();
    });

    it('flags an oplog window below an hour', () => {
      renderPage('rs-id');

      expect(
        within(memberRows()[0]).getByTestId('om-threshold-error')
      ).toBeVisible();
    });

    it('links each hostname to the member’s dashboard', () => {
      renderPage('rs-id');

      expect(
        screen.getByRole('link', { name: 'rpt-2.eu:27017' })
      ).toHaveAttribute(
        'href',
        '/graph/d/mongodb-instance-summary/mongodb-instance-summary?var-service_name=rpt-2'
      );
    });

    it('opens a member’s dashboards from its menu', () => {
      renderPage('rs-id');
      fireEvent.click(
        screen.getByRole('button', { name: 'Actions for rpt-1.eu:27017' })
      );

      const items = screen.getAllByRole('menuitem');
      expect(items).toHaveLength(1);
      expect(items[0]).toHaveTextContent('Open in PMM dashboards');
      expect(items[0]).toHaveAttribute(
        'href',
        '/graph/d/mongodb-instance-summary/mongodb-instance-summary?var-service_name=rpt-1'
      );
    });

    it('groups a sharded cluster into routers, config servers and shards', () => {
      renderPage('sharded-id');

      expect(
        screen
          .getAllByTestId('om-member-group')
          .map((group) => group.textContent)
      ).toEqual([
        'Routers2 members',
        'Config servers1 member',
        'rs-a1 member',
        'rs-b1 member',
      ]);
      const [expandHeader] = within(
        screen.getByTestId('om-members-section')
      ).getAllByRole('columnheader');
      expect(expandHeader).not.toHaveTextContent('Expand');
      expect(
        within(expandHeader).getByRole('button', {
          name: /^(Expand|Collapse) all$/,
        })
      ).toBeVisible();
    });

    it('keeps the groups in order while sorting the members', () => {
      renderPage('sharded-id');
      const groups = () =>
        screen
          .getAllByTestId('om-member-group')
          .map((group) => group.textContent);
      const order = groups();

      for (const column of ['Role', 'Oplog window']) {
        const header = screen.getByRole('columnheader', {
          name: new RegExp(`^${column}`),
        });
        fireEvent.click(within(header).getByRole('button', { name: /Sort/ }));
        expect(groups()).toEqual(order);
        fireEvent.click(within(header).getByRole('button', { name: /Sort/ }));
        expect(groups()).toEqual(order);
      }
    });
  });

  describe('trends', () => {
    it('shows the history and workload for a replica set, and leaves them off a sharded cluster', () => {
      const { unmount } = renderPage('rs-id');
      expect(
        within(screen.getByTestId('om-history')).getByRole('heading', {
          name: 'Oplog window vs replication lag',
        })
      ).toBeVisible();
      expect(
        within(screen.getByTestId('om-workload')).getByRole('heading', {
          name: 'Workload and read routing',
        })
      ).toBeVisible();
      unmount();

      renderPage('sharded-id');
      expect(screen.queryByTestId('om-history')).not.toBeInTheDocument();
      expect(screen.queryByTestId('om-workload')).not.toBeInTheDocument();
    });

    it('splits the reads by member and sums up the workload', () => {
      withTrends({
        workload: {
          readsByMember: { 'rpt-1-id': 120, 'rpt-3-id': 30, 'rpt-2-id': 0 },
          operationsPerSecond: 200,
          readsPerSecond: 150,
          writesPerSecond: 50,
        },
      });
      renderPage('rs-id');

      const workload = within(screen.getByTestId('om-workload'));
      expect(
        workload.getByRole('list', { name: 'Reads by member' })
      ).toBeInTheDocument();
      expect(
        workload.getByText('rpt-1.eu:27017 (primary) · 120/s')
      ).toBeVisible();
      expect(
        workload.getByText('rpt-3.eu:27017 (secondary) · 30/s')
      ).toBeVisible();
      expect(workload.getByText('150 reads')).toBeVisible();
      expect(workload.getByText('50 writes')).toBeVisible();
    });

    it('shows no reads in both the routing and the latency, whatever the oplog fetches took', () => {
      withTrends({
        workload: {
          readsByMember: { 'rpt-1-id': 0 },
          readsPerSecond: 0,
          readLatencyMs: 1.2,
        },
      });
      renderPage('rs-id');

      expect(
        within(screen.getByTestId('om-workload')).getByText(
          'No reads in the last hour.'
        )
      ).toBeVisible();
      expect(tile('Read latency (avg)')).toHaveTextContent('No reads');
      expect(tile('Read latency (avg)')).not.toHaveTextContent('1.2 ms');
    });

    it('shows the read latency of a cluster that served reads', () => {
      withTrends({
        workload: {
          readsByMember: { 'rpt-1-id': 3 },
          readsPerSecond: 3,
          readLatencyMs: 1.2,
        },
      });
      renderPage('rs-id');

      expect(tile('Read latency (avg)')).toHaveTextContent('1.2 ms');
    });

    it('holds the read routing place while the workload loads', () => {
      withTrends({ workloadStatus: 'pending' });
      renderPage('rs-id');

      expect(
        screen.getByTestId('om-read-routing').querySelector('.MuiSkeleton-root')
      ).not.toBeNull();
    });

    it('marks the read routing unavailable when the workload fails', () => {
      withTrends({ workloadError: new Error('workload failed') });
      renderPage('rs-id');

      expect(
        within(screen.getByTestId('om-read-routing')).getByLabelText(
          /^Metrics unavailable/
        )
      ).toBeInTheDocument();
    });

    it('marks the read routing not collected rather than idle without read counters', () => {
      withTrends({ workload: { readsByMember: {} } });
      renderPage('rs-id');

      const routing = within(screen.getByTestId('om-read-routing'));
      expect(routing.getByLabelText(/^Not collected/)).toBeInTheDocument();
      expect(routing.queryByText('No reads in the last hour.')).toBeNull();
    });

    it('opens Query Analytics on the cluster’s members', () => {
      renderPage('rs-id');

      expect(
        screen.getByRole('link', { name: 'Analyze slow queries in QAN' })
      ).toHaveAttribute(
        'href',
        '/graph/d/pmm-qan/pmm-query-analytics?from=now-1h&to=now&var-service_name=rpt-1&var-service_name=rpt-3&var-service_name=rpt-2'
      );
    });

    it('explains a history or workload that could not be read', () => {
      withTrends({
        historyError: new Error('history failed'),
        workloadError: new Error('workload failed'),
      });
      renderPage('rs-id');

      expect(
        within(screen.getByTestId('om-history')).getByTestId('om-error')
      ).toHaveTextContent(
        'Could not read the oplog window and lag history: history failed'
      );
      expect(
        within(screen.getByTestId('om-workload')).getByTestId('om-error')
      ).toHaveTextContent('Could not read the workload: workload failed');
    });
  });

  describe('metrics', () => {
    it('adds FCV and region to the header', () => {
      renderPage('rs-id');

      const chips = screen.getByTestId('om-cluster-chips');
      expect(chips).toHaveTextContent('FCV 6.0');
      expect(chips).toHaveTextContent('eu-central-1');
    });

    it('sums up a replica set at a glance', () => {
      renderPage('rs-id');

      expect(tile('Min oplog window')).toHaveTextContent(
        /55m.*rpt-1\.eu:27017.*target ≥ 1h/
      );
      expect(
        within(tile('Min oplog window')).getByTestId('om-glance-status-error')
      ).toBeInTheDocument();
      expect(tile('Last successful backup')).toHaveTextContent(
        'No PBM backup foundPITR continuous'
      );
      expect(tile('Lowest free disk')).toHaveTextContent(
        '61 GiBrpt-3.eu:27017~26 days at current growth'
      );
      expect(tile('Write latency (avg)')).toHaveTextContent(
        '31 mslast 5 min7-day average 18 ms'
      );
      expect(tile('Failover candidate')).toHaveTextContent(
        /rpt-2\.eu:27017.*lag 0s.*next: rpt-3\.eu:27017 \(lag 45s\)/
      );
      expect(tile('Members up')).toHaveTextContent(
        '3 / 3majority needs 2tolerates 1 failure'
      );
    });

    it('marks Members up as critical once any member is down', () => {
      withThirdMember('SERVICE_STATUS_DOWN');
      renderPage('rs-id');

      expect(tile('Members up')).toHaveTextContent('2 / 3');
      expect(
        within(tile('Members up')).getByTestId('om-glance-status-error')
      ).toBeInTheDocument();
      expect(screen.getByTestId('om-cluster-diagram')).toHaveStyle({
        color: primitives.tech.redis[500],
      });
    });

    it('draws a healthy cluster in the neutral tone', () => {
      renderPage('rs-id');

      expect(screen.getByTestId('om-cluster-diagram')).not.toHaveStyle({
        color: primitives.tech.redis[500],
      });
      expect(screen.getByTestId('om-cluster-diagram')).toHaveTextContent(
        'reporting'
      );
    });

    it('draws an unknown cluster in the same neutral tone as a healthy one', () => {
      const { unmount } = renderPage('rs-id');
      const healthy = getComputedStyle(
        screen.getByTestId('om-cluster-diagram')
      ).color;
      unmount();
      withThirdMember('SERVICE_STATUS_UNSPECIFIED');
      renderPage('rs-id');

      expect(screen.getByTestId('om-cluster-diagram')).toHaveStyle({
        color: healthy,
      });
    });

    it('says an idle cluster has no writes rather than an uncollected latency', () => {
      withMetrics({
        ...readings(),
        writeLatencyMs: undefined,
        writesIdle: true,
      });
      renderPage('rs-id');

      expect(tile('Write latency (avg)')).toHaveTextContent('No writes');
      expect(
        within(tile('Write latency (avg)')).queryByLabelText(/^Not collected/)
      ).toBeNull();
    });

    it('leaves the replica set tiles off a standalone, and the section off a sharded cluster', () => {
      renderPage('solo-id');
      expect(
        within(screen.getByTestId('om-at-a-glance')).getAllByTestId(
          'om-glance-tile'
        )
      ).toHaveLength(4);
      expect(screen.getByText('Standalone at a glance')).toBeInTheDocument();
    });

    it('shows no at-a-glance section for a sharded cluster', () => {
      renderPage('sharded-id');
      expect(screen.queryByTestId('om-at-a-glance')).toBeNull();
    });

    it('fills the members’ database readings, and says what was not collected', () => {
      renderPage('rs-id');

      const [primary, secondary] = memberRows();
      expect(primary).toHaveTextContent('3.1K');
      expect(primary).toHaveTextContent('0.05%');
      expect(primary).toHaveTextContent('340');
      expect(
        within(secondary).getAllByLabelText(/^Not collected/).length
      ).toBeGreaterThan(0);
    });

    it('switches the members to infrastructure readings, kept in the URL', () => {
      renderPage('rs-id');
      fireEvent.click(
        screen.getByRole('button', { name: 'Infrastructure metrics' })
      );

      expect(screen.getByRole('columnheader', { name: /^CPU/ })).toBeVisible();
      expect(
        screen.queryByRole('columnheader', { name: /^Ops\/s/ })
      ).toBeNull();
      expect(memberRows()[0]).toHaveTextContent('1.0%');
      expect(memberRows()[0]).toHaveTextContent('180 GiB');
      expect(screen.getByTestId('location')).toHaveTextContent(
        'members.view=infrastructure'
      );
    });

    it('shows placeholders while the readings load', () => {
      withMetrics(undefined, { status: 'pending' });
      renderPage('rs-id');

      expect(
        within(tile('Write latency (avg)')).queryByText('31 ms')
      ).toBeNull();
      expect(memberRows()[0].querySelector('.MuiSkeleton-root')).not.toBeNull();
      expect(screen.queryByText('No PBM backup found')).toBeNull();
    });

    it('warns when the readings cannot be read, and keeps the rest of the page', () => {
      withMetrics(undefined, {
        status: 'unavailable',
        error: new Error('Forbidden'),
      });
      renderPage('rs-id');

      expect(
        screen.getByText('Could not read the cluster’s metrics')
      ).toBeInTheDocument();
      expect(screen.getByText('Forbidden')).toBeInTheDocument();
      expect(
        within(memberRows()[0]).getAllByLabelText(/^Metrics unavailable/).length
      ).toBeGreaterThan(0);
      expect(memberRows()).toHaveLength(3);
      expect(screen.queryByText('No PBM backup found')).toBeNull();
    });

    it('keeps the details of readings that loaded when another read fails', () => {
      withMetrics(readings(), {
        status: 'unavailable',
        error: new Error('baseline timed out'),
      });
      renderPage('rs-id');

      expect(tile('Lowest free disk')).toHaveTextContent(
        '61 GiBrpt-3.eu:27017~26 days at current growth'
      );
      expect(tile('Last successful backup')).toHaveTextContent(
        'No PBM backup foundPITR continuous'
      );
    });
  });

  describe('backup', () => {
    const managed = () =>
      loaded(
        topology([
          {
            env_name: 'production',
            clusters: [
              replicaSetCluster({
                id: 'rs-id',
                managed: true,
                om_cluster_id: 'c-rs',
              }),
            ],
          },
        ])
      );
    const summary = {
      cluster_id: 'c-rs',
      state: 'read',
      reason: '',
      storage_type: 's3',
      backup_count: 2,
      stale: false,
      read_at: '2026-12-29T10:00:00Z',
      installed_by_operations: true,
      backup_owner: 'operations',
      configure: { state: 'applied', operation_id: 'op-1' },
      agents: [
        {
          host: 'rpt-1:27017',
          version: 'v2.17.0',
          role: '',
          ok: true,
          storage_error: false,
        },
        {
          host: 'rpt-2:27017',
          version: 'v2.17.0',
          role: '',
          ok: false,
          storage_error: false,
        },
      ],
      pitr: { configured: true, running: true },
      last_backup: {
        name: '2026-12-29T09:00:00Z',
        type: 'logical',
        status: 'done',
      },
    };
    const section = () => screen.getByTestId('om-cluster-backup');
    const button = (name: string) =>
      within(section()).getByRole('button', { name });

    it('shows a managed cluster its PBM, storage and last backup', () => {
      managed();
      pbmSummaries.current = [summary];
      renderPage('rs-id');

      expect(within(section()).getByTestId('om-pbm-state')).toHaveTextContent(
        'Configured'
      );
      for (const text of [
        'Version v2.17.0',
        '1 of 2 agents up',
        'Installed by PMM',
        'PITR on',
        '2026-12-29T09:00:00Z (done)',
        '2 backups in storage',
      ]) {
        expect(section()).toHaveTextContent(text);
      }
      expect(within(section()).queryByTestId('om-pbm-elsewhere')).toBeNull();
    });

    it('shows the policy the cluster follows and when its next backup is due', () => {
      managed();
      pbmSummaries.current = [summary];
      viewerSettings.current = [
        {
          key: 'backup.policy',
          source: 'OM_SETTING_SOURCE_PROJECT',
          is_set: true,
          has_override: false,
          value: 'p-1',
        },
      ];
      backupSchedule.current = {
        state: 'BACKUP_SCHEDULE_STATE_ACTIVE',
        policy_id: 'p-1',
        policy_name: 'Daily & weekly',
        rules: [
          {
            rule_id: 'r-1',
            name: 'weekly',
            enabled: true,
            next_due_at: '2030-01-05T02:00:00Z',
          },
          {
            rule_id: 'r-2',
            name: 'daily',
            enabled: true,
            next_due_at: '2030-01-01T02:00:00Z',
          },
          {
            rule_id: 'r-3',
            name: 'off',
            enabled: false,
            next_due_at: '2029-01-01T02:00:00Z',
          },
          {
            rule_id: 'r-4',
            name: 'broken',
            enabled: true,
            next_due_at: '2029-01-01T02:00:00Z',
            schedule_error: 'bad cron',
          },
        ],
      };
      renderPage('rs-id');

      expect(
        within(section()).getByRole('link', {
          name: 'Open the backup policy Daily & weekly on the Backup policies page',
        })
      ).toHaveAttribute(
        'href',
        '/operations/backup-policies?policies.f.name=Daily+%26+weekly'
      );
      expect(section()).toHaveTextContent('Inherited from the project');
      expect(within(section()).getByTestId('om-next-backup')).toHaveTextContent(
        /^Next backup .+, rule daily$/
      );
    });

    it('says when the cluster follows no backup policy', () => {
      managed();
      pbmSummaries.current = [summary];
      backupSchedule.current = { state: 'BACKUP_SCHEDULE_STATE_NO_POLICY' };
      renderPage('rs-id');

      expect(
        within(section()).getByTestId('om-backup-policy')
      ).toHaveTextContent('No backup policy');
      expect(within(section()).getByTestId('om-next-backup')).toHaveTextContent(
        'No scheduled backups'
      );
    });

    it('says why a policy takes no backups of the cluster', () => {
      managed();
      pbmSummaries.current = [summary];
      backupSchedule.current = {
        state: 'BACKUP_SCHEDULE_STATE_PAUSED',
        policy_id: 'p-1',
        policy_name: 'Daily',
        rules: [
          {
            rule_id: 'r-1',
            name: 'daily',
            enabled: true,
            next_due_at: '2030-01-01T02:00:00Z',
          },
        ],
      };
      renderPage('rs-id');

      expect(within(section()).getByTestId('om-next-backup')).toHaveTextContent(
        'The scheduled backups of this cluster are paused'
      );
    });

    it('shows an admin where the backups go and others only that it is set', () => {
      managed();
      pbmSummaries.current = [summary];
      const storage = {
        key: 'backup.storage',
        source: 'OM_SETTING_SOURCE_CLUSTER',
        is_set: true,
        has_override: true,
      };
      adminSettings.current = [
        {
          ...storage,
          value: {
            type: 's3_compatible',
            s3: { bucket: 'pbm', endpoint: 'http://s3:9000' },
          },
        },
      ];
      viewerSettings.current = [{ ...storage, value: null }];
      const { unmount } = renderPage('rs-id');

      expect(section()).toHaveTextContent(
        'S3-compatible bucket pbm at http://s3:9000'
      );
      unmount();

      asReadOnlyReader();
      renderPage('rs-id');
      expect(section()).toHaveTextContent('Set; details are for admins');
      expect(section()).not.toHaveTextContent('bucket pbm');
    });

    const menuItems = () => {
      fireEvent.click(button('More backup actions'));
      return screen.getAllByRole('menuitem').map((item) => item.textContent);
    };

    it('offers its pressing backup action as a button and the rest in a menu', () => {
      managed();
      pbmSummaries.current = [summary];
      renderPage('rs-id');

      // The settings are still being read, so Back up now waits for them.
      expect(button('Back up now')).toBeDisabled();
      for (const name of [/^Backups/, /^Backup settings/, /PBM$/]) {
        expect(within(section()).queryByRole('button', { name })).toBeNull();
      }

      // PBM has the settings, so configuring it again only reads the storage anew.
      expect(menuItems()).toEqual([
        'Backups (2)',
        'Backup settings',
        'Configure PBM',
        'Uninstall PBM',
      ]);
      fireEvent.click(screen.getByRole('menuitem', { name: 'Backups (2)' }));
      expect(
        screen.getByRole('dialog', { name: 'Backups of reporting' })
      ).toBeInTheDocument();
    });

    it('puts the last restore in the menu', () => {
      managed();
      pbmSummaries.current = [summary];
      operations.current = [
        {
          id: 'op-r',
          kind: 'restore.run',
          cluster_id: 'c-rs',
          status: 'succeeded',
          started_at: '2026-12-29T09:00:00Z',
        },
      ];
      renderPage('rs-id');

      expect(
        within(section()).queryByRole('button', { name: /restore/ })
      ).toBeNull();
      expect(menuItems()).toEqual([
        'Backups (2)',
        'Show last restore',
        'Backup settings',
        'Configure PBM',
        'Uninstall PBM',
      ]);
      fireEvent.click(
        screen.getByRole('menuitem', { name: 'Show last restore' })
      );
      expect(
        screen.getByRole('dialog', { name: 'Restore last on reporting' })
      ).toBeInTheDocument();
    });

    it.each([
      [
        'settings PBM does not have yet',
        { state: 'pending_apply', operation_id: '' },
      ],
      [
        'a member without the storage key',
        {
          state: 'applied',
          operation_id: 'op-1',
          reason: 'storage_key_missing',
        },
      ],
    ])('offers Configure PBM as a button for %s', (_, configure) => {
      managed();
      pbmSummaries.current = [{ ...summary, configure }];
      renderPage('rs-id');

      expect(button('Configure PBM')).toBeEnabled();
      expect(menuItems()).toEqual([
        'Backups (2)',
        'Backup settings',
        'Uninstall PBM',
      ]);
    });

    it.each([
      ['an admin', () => {}],
      ['a viewer', asReadOnlyReader],
    ])('offers %s the backups and the backup settings', (_who, as) => {
      as();
      managed();
      pbmSummaries.current = [summary];
      renderPage('rs-id');

      expect(menuItems().slice(0, 2)).toEqual([
        'Backups (2)',
        'Backup settings',
      ]);
      fireEvent.click(
        screen.getByRole('menuitem', { name: 'Backup settings' })
      );
      expect(
        screen.getByRole('dialog', { name: 'Backup settings of reporting' })
      ).toBeInTheDocument();
    });

    it('warns where PBM’s password cannot be encrypted at rest', () => {
      managed();
      pbmSummaries.current = [
        {
          ...summary,
          members: [
            {
              member_id: 'm-1',
              host: 'rpt-1',
              installed: true,
              uri_on_command_line: false,
              seen: true,
              connection_form: 'group_file',
            },
          ],
        },
      ];
      renderPage('rs-id');

      expect(
        within(section()).getByTestId('om-pbm-at-rest-icon')
      ).toBeInTheDocument();
    });

    it('scrolls to the backup section only when the link asks for it', () => {
      const scrollIntoView = vi.fn();
      // jsdom does not scroll.
      Element.prototype.scrollIntoView = scrollIntoView;
      try {
        managed();
        pbmSummaries.current = [summary];
        const { unmount } = renderPage('rs-id');
        expect(scrollIntoView).not.toHaveBeenCalled();
        unmount();

        renderPage('rs-id#backup');
        expect(scrollIntoView).toHaveBeenCalledTimes(1);
        expect(scrollIntoView.mock.contexts[0]).toBe(section());
      } finally {
        delete (Element.prototype as Partial<Element>).scrollIntoView;
      }
    });

    it('offers Install PBM where the cluster has none', () => {
      managed();
      pbmSummaries.current = [
        {
          ...summary,
          state: 'not_installed',
          installed_by_operations: false,
          backup_owner: '',
          agents: [],
          last_backup: null,
          configure: null,
        },
      ];
      renderPage('rs-id');

      expect(section()).toHaveTextContent('Not installed');
      fireEvent.click(button('Install PBM'));
      expect(
        screen.getByRole('dialog', { name: 'Install PBM on reporting' })
      ).toBeInTheDocument();
    });

    it('says why a PBM that PMM did not install offers nothing, and hides the settings PMM would apply', () => {
      managed();
      pbmSummaries.current = [
        { ...summary, installed_by_operations: false, backup_owner: '' },
      ];
      clusterBackups.current = [
        {
          backup_id: 'b1',
          name: '2026-12-29T09:00:00Z',
          status: 'BACKUP_STATUS_DONE',
          type: 'logical',
          origin: 'BACKUP_ORIGIN_FOUND',
          started_at: '2026-12-29T09:00:00Z',
        },
      ];
      renderPage('rs-id');

      expect(section()).toHaveTextContent('Installed outside PMM');
      expect(
        within(section()).getByTestId('om-pbm-elsewhere')
      ).toHaveTextContent('PMM did not install it');
      for (const name of [
        'Install PBM',
        'Back up now',
        'Configure PBM',
        /^Restore backup/,
      ]) {
        expect(within(section()).queryByRole('button', { name })).toBeNull();
      }
      for (const fact of ['Policy', 'Storage']) {
        expect(within(section()).queryByText(fact)).toBeNull();
      }
      expect(section()).toHaveTextContent('Last backup');
    });

    it('lists the newest five backups', () => {
      managed();
      pbmSummaries.current = [summary];
      clusterBackups.current = [
        {
          backup_id: 'b1',
          status: 'BACKUP_STATUS_DONE',
          type: 'logical',
          started_at: '2026-12-29T09:00:00Z',
        },
        {
          backup_id: 'b2',
          status: 'BACKUP_STATUS_FAILED',
          type: 'logical',
          started_at: '2026-12-28T09:00:00Z',
        },
      ];
      renderPage('rs-id');

      const rows = within(section()).getAllByTestId('om-recent-backup');
      expect(rows.map((row) => row.textContent)).toEqual([
        expect.stringContaining('Done'),
        expect.stringContaining('Failed'),
      ]);
      expect(useClusterBackups).toHaveBeenCalledWith('c-rs', {
        pageIndex: 0,
        pageSize: 5,
      });
    });

    it('says what took each recent backup, and restores one', () => {
      managed();
      pbmSummaries.current = [summary];
      backupPolicies.current = [
        {
          policy_id: 'p-1',
          name: 'Nightly',
          rules: [{ rule_id: 'r-1', name: 'daily' }],
        },
      ];
      const backup = {
        status: 'BACKUP_STATUS_DONE',
        type: 'logical',
        started_at: '2026-12-29T09:00:00Z',
      };
      clusterBackups.current = [
        {
          ...backup,
          backup_id: 'b1',
          name: '2026-12-29T09:00:00Z',
          origin: 'BACKUP_ORIGIN_SCHEDULED',
          rule_id: 'r-1',
          rule_name: 'daily',
        },
        {
          ...backup,
          backup_id: 'b2',
          name: '2026-12-28T09:00:00Z',
          origin: 'BACKUP_ORIGIN_ON_DEMAND',
        },
        {
          ...backup,
          backup_id: 'b3',
          name: '2026-12-27T09:00:00Z',
          origin: 'BACKUP_ORIGIN_FOUND',
          status: 'BACKUP_STATUS_FAILED',
        },
      ];
      renderPage('rs-id');

      expect(
        within(section())
          .getAllByTestId('om-backup-origin')
          .map((origin) => origin.textContent)
      ).toEqual([
        'Rule daily of policy Nightly',
        'On demand',
        'Found in storage',
      ]);
      expect(
        within(section()).getByRole('link', {
          name: 'Open the backup policy Nightly on the Backup policies page',
        })
      ).toHaveAttribute(
        'href',
        '/operations/backup-policies?policies.f.name=Nightly'
      );
      expect(button('Restore backup 2026-12-27T09:00:00Z')).toBeDisabled();

      fireEvent.click(button('Restore backup 2026-12-29T09:00:00Z'));
      expect(
        screen.getByRole('dialog', {
          name: 'Restore 2026-12-29T09:00:00Z on reporting',
        })
      ).toBeInTheDocument();
    });

    it('offers a reader no restore of a recent backup', () => {
      asReadOnlyReader();
      managed();
      pbmSummaries.current = [summary];
      clusterBackups.current = [
        {
          backup_id: 'b1',
          name: '2026-12-29T09:00:00Z',
          status: 'BACKUP_STATUS_DONE',
          type: 'logical',
          origin: 'BACKUP_ORIGIN_ON_DEMAND',
        },
      ];
      renderPage('rs-id');

      expect(
        within(section()).getByTestId('om-backup-origin')
      ).toHaveTextContent('On demand');
      expect(
        within(section()).queryByRole('button', { name: /^Restore backup/ })
      ).toBeNull();
    });

    it('shows a write block after a restore on the card, with the way to lift it', () => {
      managed();
      pbmSummaries.current = [
        { ...summary, writes_blocked_since: '2026-12-29T09:00:00Z' },
      ];
      renderPage('rs-id');

      expect(
        within(section()).getByTestId('om-writes-blocked-notice')
      ).toBeVisible();
      fireEvent.click(button('Allow writes'));
      expect(
        screen.getByRole('dialog', { name: 'Allow writes on reporting' })
      ).toBeInTheDocument();
    });

    it('warns on the card of a partly restored cluster, with the ways out', () => {
      managed();
      pbmSummaries.current = [
        {
          ...summary,
          partly_restored_since: '2026-12-29T09:00:00Z',
          mark_repaired_phrase: 'repair reporting',
        },
      ];
      renderPage('rs-id');

      expect(section()).toHaveTextContent('do not use this cluster');
      fireEvent.click(button('Restore a backup'));
      expect(
        screen.getByRole('dialog', { name: 'Backups of reporting' })
      ).toBeInTheDocument();
      fireEvent.click(button('Mark as repaired'));
      expect(
        screen.getByRole('dialog', { name: 'Mark reporting as repaired' })
      ).toBeInTheDocument();
    });

    it('says when the cluster has no backups yet', () => {
      managed();
      pbmSummaries.current = [summary];
      renderPage('rs-id');

      expect(section()).toHaveTextContent('No backups yet.');
    });

    it('tells a monitored cluster that only managed clusters are backed up', () => {
      pbmSummaries.current = [summary];
      renderPage('rs-id');

      expect(section()).toHaveTextContent(
        'Operations backs up only the clusters it manages.'
      );
      expect(within(section()).queryByTestId('om-pbm-state')).toBeNull();
    });

    it('marks the state loading before the summary arrives', () => {
      managed();
      renderPage('rs-id');

      expect(
        within(section()).getByLabelText(/^Loading backup state/)
      ).toBeInTheDocument();
    });

    it('marks the state unavailable when the summary cannot be read', () => {
      managed();
      pbmFailed.current = true;
      renderPage('rs-id');

      expect(
        within(section()).getByLabelText(/^Backup state unavailable/)
      ).toBeInTheDocument();
    });

    it('keeps a backup dialog open when a failed snapshot read replaces the details', () => {
      managed();
      pbmSummaries.current = [
        { ...summary, configure: { state: 'pending_apply', operation_id: '' } },
      ];
      const { rerender } = renderPage('rs-id');
      fireEvent.click(button('Configure PBM'));
      expect(
        screen.getByRole('dialog', { name: 'Configure PBM on reporting' })
      ).toBeInTheDocument();

      useOmTopology.mockReturnValue({
        isPending: false,
        isError: true,
        error: new Error('boom'),
      });
      rerender(page('rs-id'));

      expect(
        screen.getByText('Could not load the cluster')
      ).toBeInTheDocument();
      expect(
        screen.getByRole('dialog', { name: 'Configure PBM on reporting' })
      ).toBeInTheDocument();
    });
  });

  describe('needs attention and events', () => {
    const recentAlert = (id: string, severity: 'critical' | 'warning') => ({
      id,
      title: `Alert ${id}`,
      severity,
      entity: 'rpt-1',
      startsAt: new Date().toISOString(),
    });

    const section = (title: string) =>
      within(screen.getByTestId('om-needs-attention'))
        .getByRole('heading', { name: title })
        .closest('section') as HTMLElement;

    it('lists the three worst firing alerts and counts them all', () => {
      useClusterAlerts.mockReturnValue({
        data: ['a', 'b', 'c', 'd'].map((id) => recentAlert(id, 'warning')),
        isPending: false,
        error: null,
      });
      renderPage('rs-id');

      const alerts = section('Firing alerts');
      expect(alerts).toHaveTextContent('4');
      expect(within(alerts).getAllByTestId('om-attention-item')).toHaveLength(
        3
      );
      expect(
        within(alerts).getByRole('link', { name: 'All alerts' })
      ).toHaveAttribute('href', '/alerting/status');
    });

    it('says so when nothing needs attention', () => {
      renderPage('rs-id');

      expect(
        screen.getByText('No alerts firing for this cluster.')
      ).toBeInTheDocument();
      expect(
        screen.getByText('Every advisor check passes.')
      ).toBeInTheDocument();
    });

    it('lists a member waiting for a restart under host findings', () => {
      useOmInventoryServices.mockReturnValue({
        data: [
          inventoryService({
            server_running: true,
            installed_version: '8.0.4-1',
            running_version: '8.0.3-1',
          }),
        ],
      });
      renderPage('rs-id');

      expect(section('Host findings')).toHaveTextContent(
        'Restart pending after upgraderpt-1.eu:27017 · 8.0.4-1 installed, 8.0.3-1 running'
      );
    });

    it('leaves host findings out when there are none', () => {
      renderPage('rs-id');

      expect(
        within(screen.getByTestId('om-needs-attention')).queryByRole(
          'heading',
          { name: 'Host findings' }
        )
      ).toBeNull();
    });

    it('lists failed advisor checks', () => {
      useClusterRecommendations.mockReturnValue({
        data: [
          {
            id: 'r1',
            title: 'Resize the oplog',
            description: 'The window is short.',
            severity: 'warning',
            entity: 'rpt-1',
            readMoreUrl: 'https://docs.percona.com/oplog',
          },
        ],
        isPending: false,
        forbidden: false,
        error: null,
      });
      renderPage('rs-id');

      const recommendations = section('Recommendations');
      expect(recommendations).toHaveTextContent(
        'Resize the oplogrpt-1 · The window is short.Read more'
      );
    });

    it('leaves recommendations out for a reader who may not see advisors', () => {
      useClusterRecommendations.mockReturnValue({
        data: [],
        isPending: false,
        forbidden: true,
        error: null,
      });
      renderPage('rs-id');

      expect(
        within(screen.getByTestId('om-needs-attention')).queryByRole(
          'heading',
          {
            name: 'Recommendations',
          }
        )
      ).toBeNull();
    });

    it('jumps from Important events to the Events table and focuses its heading', async () => {
      renderPage('rs-id');

      const link = screen.getByRole('link', { name: 'All events' });
      expect(link).toHaveAttribute('href', '#om-events-table');
      fireEvent.click(link);

      await waitFor(() =>
        expect(
          screen.getByRole('heading', { level: 2, name: 'Events' })
        ).toHaveFocus()
      );
      expect(screen.getByTestId('om-events')).toHaveAttribute(
        'id',
        'om-events-table'
      );
    });

    it('lists the week’s events, alerts included, in the Events table', () => {
      useClusterAlerts.mockReturnValue({
        data: [recentAlert('a', 'critical')],
        isPending: false,
        error: null,
      });
      renderPage('rs-id');

      const events = screen.getByTestId('om-events');
      expect(events).toHaveTextContent('1 event in the last 7 days');
      expect(events).toHaveTextContent('Alert a');
      expect(section('Important events')).toHaveTextContent(
        'Nothing happened in the last 7 days.'
      );
    });
  });
});
