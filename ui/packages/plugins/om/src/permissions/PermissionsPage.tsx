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

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Stack,
  Tooltip,
  Typography,
  type ChipProps,
} from '@mui/material';
import { Table } from '@percona/peak-ui';
import type { MRT_ColumnDef } from 'material-react-table';
import { enqueueSnackbar } from 'notistack';
import { AdminAction } from '../components/AdminAction';
import { HostCommand } from '../components/HostCommand';
import { OmError } from '../components/OmError';
import { OmHeader } from '../components/OmHeader';
import {
  useDropHostPermissions,
  useOmInventoryHosts,
  type OmPermissionDrop,
} from '../inventoryHooks';
import { useOmOperations } from '../operationHooks';
import type { OmInventoryHost } from '../types';
import { pluralize } from '../format';
import { useTableUrlState } from '../useTableUrlState';
import {
  ADOPT_COMMAND,
  GROUP_LABEL,
  PERMISSION_GROUPS,
  STANDING_GRANT_COMMAND,
  dropTakesPermanent,
  groupState,
  historyLine,
  isUnrestricted,
  permissionTotals,
  readHostPermissions,
  waitingRequests,
  type WaitingRequest,
  type GroupState,
  type HelperGrant,
  type HostPermissions,
  type PermissionGroup,
} from './Permissions.utils';

/** One host row: the host, what its helper reports, and the approvals waiting on it. */
interface PermissionRow {
  host: OmInventoryHost;
  perms: HostPermissions | null;
  waiting: WaitingRequest[];
}

/** A drop the admin asked for, kept until the host stops reporting what it dropped. */
type PendingDrops = Record<string, string[]>;

const ALL = '*';

const formatTime = (iso: string) => new Date(iso).toLocaleString();

const CELL: Record<
  GroupState['kind'],
  { label: string; color: ChipProps['color']; title: string }
> = {
  not_reported: {
    label: 'Not reported',
    color: 'default',
    title: 'No scan has read this host yet.',
  },
  unrestricted: {
    label: 'Unrestricted',
    color: 'warning',
    title: 'The agent runs as root or can run anything through sudo.',
  },
  no_helper: {
    label: 'No helper',
    color: 'default',
    title: 'The pmm-operations helper is not installed on this host.',
  },
  helper_broken: {
    label: 'Not usable',
    color: 'error',
    title: 'The helper is installed but not set up, or refused the agent.',
  },
  off: {
    label: 'Off',
    color: 'default',
    title: 'The host admin turned this group off.',
  },
  grantable: {
    label: 'Needs approval',
    color: 'default',
    title:
      'Nothing is granted now. PMM waits for a host admin when an operation needs this.',
  },
  once: { label: 'Once', color: 'info', title: 'Granted for one operation.' },
  until: {
    label: 'Until',
    color: 'success',
    title: 'Granted until a set time.',
  },
  permanent: {
    label: 'Permanent',
    color: 'warning',
    title: 'Granted until someone drops it.',
  },
};

const GroupCell = ({ state }: { state: GroupState }) => {
  const cell = CELL[state.kind];
  let label = cell.label;
  let title = cell.title;
  if (state.kind === 'until') {
    label = `Until ${new Date(state.ends).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
    title = `Granted until ${formatTime(state.ends)}.`;
  } else if (state.kind === 'once') {
    title = `Granted for operation ${state.operationId} only.`;
  } else if (state.kind === 'grantable' && state.ceiling === 'pmm') {
    label = 'PMM can grant';
    title = 'Nothing is granted; PMM may grant it within the host ceiling.';
  }
  return (
    <Tooltip title={title}>
      <Chip size="small" variant="outlined" color={cell.color} label={label} />
    </Tooltip>
  );
};

const GRANT_KIND: Record<string, string> = {
  once: 'Once',
  for: 'For a time',
  default: 'Default length',
  permanent: 'Permanent',
};

const GrantLine = ({
  grant,
  pending,
  onDrop,
}: {
  grant: HelperGrant;
  pending: boolean;
  onDrop: () => void;
}) => (
  <Stack
    direction="row"
    alignItems="center"
    gap={2}
    flexWrap="wrap"
    data-testid={`om-grant-${grant.id}`}
  >
    <Chip size="small" label={GRANT_KIND[grant.kind] ?? grant.kind} />
    <Typography variant="body2" sx={{ flex: 1, minWidth: 240 }}>
      {grant.groups.join(', ')}
      {grant.ends ? ` until ${formatTime(grant.ends)}` : ', no end'}
      {grant.operation_id ? ` - operation ${grant.operation_id}` : ''}
      {grant.by ? ` - by ${grant.by}` : ''}
      {grant.created ? ` on ${formatTime(grant.created)}` : ''}
    </Typography>
    {pending ? (
      <Chip size="small" color="warning" label="Drop pending" />
    ) : (
      <AdminAction title="Drop this grant on the host now">
        <Button size="small" color="error" onClick={onDrop}>
          Drop
        </Button>
      </AdminAction>
    )}
  </Stack>
);

const Section = ({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) => (
  <Stack gap={1}>
    <Typography variant="subtitle2">{title}</Typography>
    {children}
  </Stack>
);

const HelperState = ({ row }: { row: PermissionRow }) => {
  const { perms } = row;
  if (!perms) {
    return (
      <Typography variant="body2" color="text.secondary">
        No scan has reported permissions for this host yet.
      </Typography>
    );
  }
  if (perms.state === 'absent') {
    return (
      <Typography variant="body2" color="text.secondary">
        {isUnrestricted(row.host)
          ? 'The agent runs as root or can run anything through sudo, so PMM needs no helper here. The pmm-operations helper is not installed.'
          : 'The pmm-operations helper is not installed and the agent cannot become root, so PMM cannot run root steps on this host.'}
      </Typography>
    );
  }
  return (
    <Stack gap={1}>
      <OmError
        placement="item"
        title={
          perms.state === 'no_policy'
            ? 'The helper is installed but not set up for the agent'
            : perms.state === 'refused'
              ? 'The helper refused the agent'
              : 'The helper did not answer'
        }
        messages={perms.error}
      />
      <HostCommand
        command={`sudo pmm-operations setup --account ${row.host.agent_user || 'pmm-agent'}`}
      />
    </Stack>
  );
};

const HostDetail = ({
  row,
  pending,
  onDrop,
}: {
  row: PermissionRow;
  pending: string[];
  onDrop: (grant: HelperGrant | null) => void;
}) => {
  const { perms, waiting } = row;
  const ready = perms?.state === 'ready';
  return (
    <Stack
      gap={3}
      sx={{ p: 2 }}
      data-testid={`om-permissions-detail-${row.host.node_id}`}
    >
      {ready && isUnrestricted(row.host) && (
        <Typography variant="body2" color="text.secondary">
          The agent also runs as root or can run anything through sudo, so the
          limits below do not bind it.
        </Typography>
      )}
      {ready ? (
        <Typography variant="body2" color="text.secondary">
          Helper {perms.version} for account {perms.account} through{' '}
          {perms.elevation}
          {perms.helper_sha256
            ? `, checksum ${perms.helper_sha256.slice(0, 12)}`
            : ''}
          . All limits below are set on the host.
        </Typography>
      ) : (
        <HelperState row={row} />
      )}
      {ready && (
        <Section title="Groups">
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: 'max-content max-content max-content',
              columnGap: 3,
              rowGap: 0.5,
            }}
          >
            <Typography variant="caption" color="text.secondary">
              Group
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Ceiling
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Longest grant
            </Typography>
            {PERMISSION_GROUPS.map((group) => (
              <Box key={group} sx={{ display: 'contents' }}>
                <Typography variant="body2">{group}</Typography>
                <Typography variant="body2">
                  {perms.ceilings[group] ?? 'off'}
                </Typography>
                <Typography variant="body2">
                  {perms.longest[group] ?? '-'}
                </Typography>
              </Box>
            ))}
          </Box>
          {perms.path_roots.length > 0 && (
            <Typography variant="body2" color="text.secondary">
              Data and log paths must sit under {perms.path_roots.join(', ')}.
            </Typography>
          )}
        </Section>
      )}
      {ready && (
        <Section title="Grants">
          {perms.grants.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              Nothing is granted now. PMM waits for a host admin when an
              operation needs root.
            </Typography>
          ) : (
            <>
              {perms.grants.map((grant) => (
                <GrantLine
                  key={grant.id}
                  grant={grant}
                  pending={pending.includes(grant.id) || pending.includes(ALL)}
                  onDrop={() => onDrop(grant)}
                />
              ))}
              <Box>
                <AdminAction title="Drop every grant on this host now">
                  <Button
                    size="small"
                    variant="outlined"
                    color="error"
                    disabled={pending.includes(ALL)}
                    onClick={() => onDrop(null)}
                  >
                    Drop all
                  </Button>
                </AdminAction>
              </Box>
            </>
          )}
        </Section>
      )}
      {waiting.length > 0 && (
        <Section title="Waiting for approval">
          {waiting.map((request) => (
            <Stack key={request.code} gap={0.5}>
              <Typography variant="body2" color="text.secondary">
                {request.operation_kind === 'uninstall'
                  ? 'An uninstall'
                  : 'An install'}{' '}
                needs {request.missing_groups?.join(', ')}
                {request.expires_at
                  ? `; the code works until ${formatTime(request.expires_at)}`
                  : ''}
                .
              </Typography>
              <HostCommand
                command={`sudo pmm-operations approve ${request.code}`}
              />
            </Stack>
          ))}
        </Section>
      )}
      {ready && perms.unrecorded && (
        <Section title="An install the helper does not know">
          <Typography variant="body2" color="text.secondary">
            PMM installed MongoDB here before the helper was set up, so the
            helper would refuse to remove it. A host admin can record it.
          </Typography>
          <HostCommand command={ADOPT_COMMAND} />
        </Section>
      )}
      {ready && (
        <Section title="History">
          {perms.history.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              The host has recorded nothing yet.
            </Typography>
          ) : (
            perms.history.map((event, index) => (
              <Stack
                key={`${event.time}-${index}`}
                direction="row"
                gap={2}
                data-testid="om-permissions-event"
              >
                <Typography
                  variant="body2"
                  color="text.secondary"
                  sx={{ minWidth: 180 }}
                >
                  {formatTime(event.time)}
                </Typography>
                <Typography variant="body2">{historyLine(event)}</Typography>
              </Stack>
            ))
          )}
        </Section>
      )}
      {ready && (
        <Section title="Let installs go ahead for a while">
          <HostCommand command={STANDING_GRANT_COMMAND} />
        </Section>
      )}
    </Stack>
  );
};

/** The drop an admin is about to confirm, and whether it takes a permanent grant. */
interface DropTarget {
  host: OmInventoryHost;
  grant: HelperGrant | null;
  permanent: boolean;
}

const DropDialog = ({
  target,
  busy,
  onCancel,
  onConfirm,
}: {
  target: DropTarget | null;
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) => (
  <Dialog open={target !== null} onClose={busy ? undefined : onCancel}>
    <DialogTitle>
      {target?.grant ? 'Drop this grant?' : 'Drop every grant?'}
    </DialogTitle>
    <DialogContent>
      <DialogContentText>
        {target?.grant
          ? `The agent on ${target.host.name} loses ${target.grant.groups.join(', ')} at its next call.`
          : `The agent on ${target?.host.name} loses every grant at its next call.`}{' '}
        An operation running there fails at its next root step. Only a host
        admin can grant it again.
      </DialogContentText>
      {target?.permanent && (
        <DialogContentText sx={{ mt: 2 }}>
          {target.grant
            ? 'This permanent grant was made on the host. Drop it only if the host admin agrees.'
            : 'This host holds a permanent grant made on the host. Drop every grant only if the host admin agrees.'}
        </DialogContentText>
      )}
    </DialogContent>
    <DialogActions>
      <Button onClick={onCancel} disabled={busy}>
        Cancel
      </Button>
      <Button
        color="error"
        variant="contained"
        onClick={onConfirm}
        disabled={busy}
      >
        {busy ? 'Dropping...' : 'Drop'}
      </Button>
    </DialogActions>
  </Dialog>
);

/**
 * Operations' permissions page: each host against the helper's four groups, with its limits,
 * grants, waiting approvals and Drop, as the hosts report them.
 */
export const PermissionsPage = () => {
  const hosts = useOmInventoryHosts();
  const operations = useOmOperations();
  const drop = useDropHostPermissions();
  const [target, setTarget] = useState<DropTarget | null>(null);
  const [pending, setPending] = useState<PendingDrops>({});
  const tableProps = useTableUrlState({
    paramPrefix: 'permissions',
    sync: { pagination: false, filters: false },
  });

  const waiting = useMemo(
    () => waitingRequests(operations.data ?? []),
    [operations.data]
  );
  // PMM Server's own node is never an operation's target.
  const targets = useMemo(
    () => (hosts.data ?? []).filter((host) => !host.is_pmm_server_node),
    [hosts.data]
  );
  const rows = useMemo<PermissionRow[]>(
    () =>
      targets.map((host) => ({
        host,
        perms: readHostPermissions(host),
        waiting: waiting.get(host.node_id) ?? [],
      })),
    [targets, waiting]
  );
  const totals = useMemo(
    () => permissionTotals(targets, waiting, Date.now()),
    [targets, waiting]
  );

  // A pending drop ends when the host stops reporting what was dropped.
  useEffect(() => {
    setPending((current) => {
      const next: PendingDrops = {};
      for (const row of rows) {
        const ids = row.perms?.grants.map((grant) => grant.id) ?? [];
        const still = (current[row.host.node_id] ?? []).filter((id) =>
          id === ALL ? ids.length > 0 : ids.includes(id)
        );
        if (still.length > 0) {
          next[row.host.node_id] = still;
        }
      }
      return next;
    });
  }, [rows]);

  const columns = useMemo<MRT_ColumnDef<PermissionRow>[]>(
    () => [
      {
        id: 'host',
        header: 'Node',
        accessorFn: (row) => row.host.name,
        Cell: ({ row }) => (
          <Stack>
            <Typography variant="body2">{row.original.host.name}</Typography>
            {row.original.host.address &&
              row.original.host.address !== row.original.host.name && (
                <Typography variant="caption" color="text.secondary">
                  {row.original.host.address}
                </Typography>
              )}
          </Stack>
        ),
      },
      ...PERMISSION_GROUPS.map(
        (group: PermissionGroup): MRT_ColumnDef<PermissionRow> => ({
          id: group,
          header: GROUP_LABEL[group],
          enableGlobalFilter: false,
          accessorFn: (row) => groupState(row.host, row.perms, group).kind,
          Cell: ({ row }) => (
            <GroupCell
              state={groupState(row.original.host, row.original.perms, group)}
            />
          ),
        })
      ),
      {
        id: 'waiting',
        header: 'Waiting',
        enableGlobalFilter: false,
        accessorFn: (row) => row.waiting.length,
        Cell: ({ row }) =>
          row.original.waiting.length > 0 ? (
            <Chip
              size="small"
              color="warning"
              label={`Code ${row.original.waiting.map((request) => request.code).join(', ')}`}
            />
          ) : null,
      },
    ],
    []
  );

  const confirmDrop = () => {
    if (!target) {
      return;
    }
    const nodeId = target.host.node_id;
    const key = target.grant ? target.grant.id : ALL;
    const confirmPermanent = target.permanent;
    const request: OmPermissionDrop = target.grant
      ? { nodeId, grantId: target.grant.id, confirmPermanent }
      : { nodeId, all: true, confirmPermanent };
    drop.mutate(request, {
      onSuccess: (result) => {
        setPending((current) => ({
          ...current,
          [nodeId]: [...(current[nodeId] ?? []), key],
        }));
        setTarget(null);
        enqueueSnackbar(
          result.done
            ? `Dropped on ${target.host.name}.`
            : `The drop is still running on ${target.host.name}.`,
          { variant: result.done ? 'success' : 'info' }
        );
      },
      onError: (error) => {
        setTarget(null);
        enqueueSnackbar(error.message, { variant: 'error' });
      },
    });
  };

  return (
    <Box>
      <OmHeader
        title="Permissions"
        subtitle={
          <Typography variant="body2" color="text.secondary">
            What each host lets PMM do as root, through the pmm-operations
            helper. Host admins grant on the host; PMM drops what operations no
            longer need.
          </Typography>
        }
      />
      <Stack
        direction="row"
        gap={1}
        flexWrap="wrap"
        sx={{ mt: 2 }}
        data-testid="om-permission-totals"
      >
        <Chip
          label={`${totals.unrestricted} unrestricted ${pluralize(totals.unrestricted, 'host')}`}
          color={totals.unrestricted ? 'warning' : 'default'}
        />
        <Chip
          label={`${totals.permanent} permanent ${pluralize(totals.permanent, 'grant')}`}
          color={totals.permanent ? 'warning' : 'default'}
        />
        <Chip
          label={`${totals.endingSoon} ${pluralize(totals.endingSoon, 'grant')} ending within a day`}
        />
        <Chip
          label={`${totals.waiting} ${pluralize(totals.waiting, 'host')} waiting for approval`}
          color={totals.waiting ? 'info' : 'default'}
        />
      </Stack>
      <Box sx={{ mt: 3 }}>
        {hosts.isPending ? (
          <Stack alignItems="center" sx={{ py: 6 }}>
            <CircularProgress />
          </Stack>
        ) : hosts.isError ? (
          <OmError
            placement="load"
            title="Could not load the hosts"
            messages={hosts.error.message}
          />
        ) : (
          <Table
            {...tableProps}
            tableName="om-permissions"
            columns={columns}
            data={rows}
            getRowId={(row) => row.host.node_id}
            noDataMessage="No hosts yet"
            enablePagination={false}
            enableColumnFilters={false}
            enableColumnActions={false}
            enableHiding={false}
            enableExpanding
            renderDetailPanel={({ row }) => (
              <HostDetail
                row={row.original}
                pending={pending[row.original.host.node_id] ?? []}
                onDrop={(grant) =>
                  setTarget({
                    host: row.original.host,
                    grant,
                    permanent: dropTakesPermanent(row.original.perms, grant),
                  })
                }
              />
            )}
          />
        )}
      </Box>
      <DropDialog
        target={target}
        busy={drop.isPending}
        onCancel={() => setTarget(null)}
        onConfirm={confirmDrop}
      />
    </Box>
  );
};
