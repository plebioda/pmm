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
import { type ReactNode, useEffect, useRef } from 'react';
import { Link as RouterLink, useLocation } from 'react-router-dom';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Chip from '@mui/material/Chip';
import Link from '@mui/material/Link';
import Paper from '@mui/material/Paper';
import Stack from '@mui/material/Stack';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import { useAuth } from '@pmm-extensions/api';
import { formatTimestamp } from '@pmm-extensions/framework';
import { useClusterBackups } from '../../../backupHooks';
import { policyPath } from '../../../backupPolicies';
import { useBackupSchedule } from '../../../backupPolicyHooks';
import {
  nextScheduledRule,
  SCHEDULE_STATE_TEXT,
} from '../../../backupSchedule';
import {
  BACKUP_POLICY_KEY,
  BACKUP_STORAGE_KEY,
  findSetting,
  isSettingSet,
  scopeName,
} from '../../../backupSettings';
import {
  BACKUP_OWNER_OPERATIONS,
  BACKUP_STATUS_COLOR,
  BACKUP_STATUS_LABEL,
  backupAgents,
  storageText,
} from '../../../backups';
import { BackupBadge } from '../../../components/BackupBadge';
import { ScheduleChips } from '../../../components/BackupScheduleDialog';
import {
  BackupsButton,
  BackupsDialog,
} from '../../../components/BackupsDialog';
import { BackupSettingsButton } from '../../../components/BackupSettingsDialog';
import { ClusterRestoreChips } from '../../../components/ClusterRestoreState';
import {
  BUSY_TITLE,
  PbmActionDialog,
  pbmActionsBusy,
  pbmActionsOf,
  useBackUpNowRefusal,
  type OfferedAction,
} from '../../../components/PbmActions';
import {
  hasSettingsToApply,
  PbmAtRestIcon,
} from '../../../components/PbmNotices';
import { useRowDialog } from '../../../components/RowDialogHost';
import {
  GatedMenuItem,
  RowOverflowMenu,
} from '../../../components/RowOverflowMenu';
import { Unavailable } from '../../../components/Unavailable';
import { CLUSTER_BACKUP_SECTION } from '../../../constants';
import { exactTime, formatBytes } from '../../../format';
import { useOmOperations } from '../../../operationHooks';
import {
  pbmByClusterId,
  pbmSummaryOf,
  unencryptedPbmMembers,
  useClusterPbmSummaries,
} from '../../../pbmHooks';
import { useOmAdminSettings, useOmSettings } from '../../../settingsHooks';
import type { OmClusterRow, OmPbmSummary } from '../../../types';
import { useOmBase } from '../../../useOmBase';
import { Messages } from '../../ClusterDetails.messages';
import { SectionHeader } from '../section-header';
import { ClusterPolicyChoice } from './ClusterPolicyChoice';

const { backup: copy } = Messages;

const RECENT_PAGE = { pageIndex: 0, pageSize: 5 };

/** Whether PBM runs on the cluster without PMM having installed it, so PMM offers it nothing. */
const installedElsewhere = (summary: OmPbmSummary): boolean =>
  summary.state !== 'not_installed' &&
  !summary.installed_by_operations &&
  summary.backup_owner !== BACKUP_OWNER_OPERATIONS;

const Fact = ({ label, children }: { label: string; children: ReactNode }) => (
  <Stack gap={0.5} sx={{ minWidth: 0 }}>
    <Typography variant="overline" color="text.secondary" lineHeight={1.5}>
      {label}
    </Typography>
    {children}
  </Stack>
);

const Line = ({ children }: { children: ReactNode }) => (
  <Typography variant="body2" color="text.secondary">
    {children}
  </Typography>
);

const PbmFact = ({ summary }: { summary: OmPbmSummary }) => {
  const agents = backupAgents(summary);
  const versions = [...new Set(agents.map((agent) => agent.version))].filter(
    Boolean
  );
  const owner = summary.installed_by_operations
    ? copy.installedByPmm
    : summary.state === 'not_installed'
      ? copy.notInstalled
      : copy.installedElsewhere;
  return (
    <Fact label={copy.pbm}>
      <Stack direction="row" alignItems="center" gap={0.5}>
        <BackupBadge summary={summary} />
        <PbmAtRestIcon members={unencryptedPbmMembers(summary)} />
      </Stack>
      {versions.length > 0 && <Line>{copy.versions(versions)}</Line>}
      {agents.length > 0 && (
        <Line>
          {copy.agentsUp(
            agents.filter((agent) => agent.ok).length,
            agents.length
          )}
        </Line>
      )}
      <Line>{owner}</Line>
    </Fact>
  );
};

// The storage's details are admin-only, so others see only whether it is set.
const StorageFact = ({ summary }: { summary: OmPbmSummary }) => {
  const { isAdmin } = useAuth();
  const scope = { cluster_id: summary.cluster_id };
  const viewerRead = useOmSettings(scope, { enabled: !isAdmin });
  const adminRead = useOmAdminSettings(scope, { enabled: isAdmin });
  const settings = isAdmin ? adminRead.data : viewerRead.data;
  const storage =
    storageText(settings) ||
    (isSettingSet(findSetting(settings, BACKUP_STORAGE_KEY))
      ? copy.storageSet
      : copy.storageNotSet);
  const pitr = summary.pitr?.running
    ? copy.pitrRunning
    : summary.pitr?.configured
      ? copy.pitrStopped
      : copy.pitrOff;
  return (
    <Fact label={copy.storage}>
      <Typography variant="body2">{storage}</Typography>
      <Line>{pitr}</Line>
    </Fact>
  );
};

const LastBackupFact = ({ summary }: { summary: OmPbmSummary }) => (
  <Fact label={copy.lastBackup}>
    <Typography variant="body2">
      {summary.last_backup
        ? `${summary.last_backup.name} (${summary.last_backup.status})`
        : copy.noBackup}
    </Typography>
    {summary.read_at && <Line>{copy.inStorage(summary.backup_count)}</Line>}
    {summary.running && (
      <Line>
        {copy.running(summary.running.type, summary.running.name ?? '')}
      </Line>
    )}
  </Fact>
);

const When = ({ value }: { value: string | null | undefined }) => {
  const at = formatTimestamp(value);
  return at ? <span title={at.title}>{at.display}</span> : <>-</>;
};

/** The policy the cluster follows, where it is set, and when its next scheduled backup is due. */
const ScheduleFact = ({
  clusterId,
  clusterName,
}: {
  clusterId: string;
  clusterName: string;
}) => {
  const base = useOmBase();
  const { data, isError } = useBackupSchedule(clusterId);
  const settings = useOmSettings({ cluster_id: clusterId });
  const policy = findSetting(settings.data, BACKUP_POLICY_KEY);
  const source = policy?.source;
  if (!data) {
    return (
      <Fact label={copy.policy}>
        <Line>{isError ? copy.scheduleUnread : '-'}</Line>
      </Fact>
    );
  }
  const next = nextScheduledRule(data);
  const name = data.policy_name ?? '';
  return (
    <Fact label={copy.policy}>
      <ClusterPolicyChoice
        clusterId={clusterId}
        clusterName={clusterName}
        policy={policy}
      >
        <Typography variant="body2" data-testid="om-backup-policy">
          {data.policy_id && name ? (
            <Link
              component={RouterLink}
              to={policyPath(base, name)}
              aria-label={copy.openPolicy(name)}
            >
              {name}
            </Link>
          ) : (
            copy.noPolicy
          )}
        </Typography>
      </ClusterPolicyChoice>
      {data.policy_id && source && (
        <Line>
          {source === 'OM_SETTING_SOURCE_CLUSTER'
            ? copy.policyHere
            : copy.policyFrom(scopeName(source))}
        </Line>
      )}
      <Line>
        <span data-testid="om-next-backup">
          {next ? (
            <>
              {copy.nextBackup} <When value={next.next_due_at} />
              {copy.ofRule(next.name)}
            </>
          ) : data.state === 'BACKUP_SCHEDULE_STATE_ACTIVE' ? (
            copy.noneDue
          ) : data.policy_id ? (
            SCHEDULE_STATE_TEXT[data.state]
          ) : (
            copy.noneScheduled
          )}
        </span>
      </Line>
      {next && <Line>{exactTime(next.next_due_at)}</Line>}
    </Fact>
  );
};

/** The cluster's newest backups; the full list, with restore and delete, is behind the Backups button. */
const RecentBackups = ({ clusterId }: { clusterId: string }) => {
  const { data, isPending, isError } = useClusterBackups(
    clusterId,
    RECENT_PAGE
  );
  const backups = data?.backups ?? [];
  let body: ReactNode;
  if (isPending) {
    body = <Line>{copy.recentLoading}</Line>;
  } else if (isError) {
    body = <Line>{copy.recentFailed}</Line>;
  } else if (backups.length === 0) {
    body = <Line>{copy.noBackups}</Line>;
  } else {
    body = (
      <Stack component="ul" gap={0.75} sx={{ m: 0, p: 0, listStyle: 'none' }}>
        {backups.map((backup) => (
          <Stack
            component="li"
            key={backup.backup_id}
            direction="row"
            alignItems="center"
            columnGap={1.5}
            flexWrap="wrap"
            data-testid="om-recent-backup"
          >
            <Typography variant="body2" sx={{ minWidth: 170 }}>
              <When value={backup.started_at} />
            </Typography>
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ minWidth: 80 }}
            >
              {backup.type}
            </Typography>
            <Chip
              size="small"
              variant="outlined"
              label={BACKUP_STATUS_LABEL[backup.status]}
              color={BACKUP_STATUS_COLOR[backup.status]}
            />
            <Typography variant="body2" color="text.secondary">
              {formatBytes(backup.size_bytes)}
            </Typography>
          </Stack>
        ))}
      </Stack>
    );
  }
  return (
    <Stack gap={1}>
      <Typography variant="subtitle2" component="h3">
        {copy.recent}
      </Typography>
      {body}
    </Stack>
  );
};

/** An offered action as a button, with why it is disabled beside it. */
const ActionButton = ({
  label,
  refusal,
  primary,
  onClick,
}: {
  label: string;
  refusal: string;
  primary: boolean;
  onClick: () => void;
}) => (
  <Tooltip title={refusal} disableInteractive>
    <Box component="span">
      <Button
        size="small"
        variant={primary ? 'contained' : 'outlined'}
        disabled={refusal !== ''}
        onClick={onClick}
      >
        {label}
      </Button>
    </Box>
  </Tooltip>
);

const BackUpNowButton = ({
  summary,
  busy,
  ...rest
}: {
  summary: OmPbmSummary;
  busy: boolean;
  label: string;
  primary: boolean;
  onClick: () => void;
}) => {
  const refusal = useBackUpNowRefusal(summary);
  return <ActionButton {...rest} refusal={busy ? BUSY_TITLE : refusal} />;
};

/** The cluster's backup actions as buttons, the rarer ones behind a menu, then its backups and settings. */
const BackupActions = ({
  summary,
  clusterName,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
}) => {
  const { canMutate } = useAuth();
  const operations = useOmOperations();
  const dialog = useRowDialog();
  const clusterOps = (operations.data ?? []).filter(
    (op) => op.cluster_id === summary.cluster_id
  );
  const offered = canMutate ? pbmActionsOf(summary, clusterOps) : [];
  const busy = pbmActionsBusy(offered, clusterOps);
  const open = (item: OfferedAction) =>
    dialog.open(
      <PbmActionDialog
        item={item}
        clusterId={summary.cluster_id}
        clusterName={clusterName}
        onChooseBackup={() =>
          dialog.open(
            <BackupsDialog
              clusterId={summary.cluster_id}
              clusterName={clusterName}
              choosing
              onClose={dialog.close}
            />
          )
        }
        onClose={dialog.close}
      />
    );
  const toApply = hasSettingsToApply(summary.configure);
  // With nothing to apply, Configure PBM only has PBM read the storage again, so it waits in the menu.
  const tucked = offered.filter(
    (item) =>
      item.action === 'uninstall' ||
      (item.action === 'configure' && !item.reopen && !toApply)
  );
  const inline = offered.filter((item) => !tucked.includes(item));
  return (
    <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
      {inline.map((item, index) => {
        const props = {
          label: item.label,
          primary: index === 0,
          onClick: () => open(item),
        };
        return item.action === 'backup' && !item.reopen ? (
          <BackUpNowButton
            key={item.label}
            summary={summary}
            busy={busy}
            {...props}
          />
        ) : (
          <ActionButton
            key={item.label}
            {...props}
            refusal={busy && !item.reopen ? BUSY_TITLE : ''}
          />
        );
      })}
      <BackupsButton summary={summary} clusterName={clusterName} />
      <BackupSettingsButton
        clusterId={summary.cluster_id}
        clusterName={clusterName}
      />
      {tucked.length > 0 && (
        <RowOverflowMenu label={copy.more}>
          {(close) =>
            tucked.map((item) => (
              <GatedMenuItem
                key={item.label}
                label={item.label}
                refusal={busy ? BUSY_TITLE : ''}
                onClick={() => {
                  open(item);
                  close();
                }}
              />
            ))
          }
        </RowOverflowMenu>
      )}
    </Stack>
  );
};

const BackupPanel = ({
  summary,
  clusterName,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
}) => (
  <Stack gap={2}>
    <Stack direction="row" gap={1} flexWrap="wrap">
      <ClusterRestoreChips summary={summary} />
      <ScheduleChips
        clusterId={summary.cluster_id}
        clusterName={clusterName}
        schedule={summary.schedule}
      />
    </Stack>
    <Box
      sx={{
        display: 'grid',
        gap: 3,
        gridTemplateColumns: {
          xs: '1fr',
          sm: 'repeat(2, minmax(0, 1fr))',
          lg: 'repeat(4, minmax(0, 1fr))',
        },
      }}
    >
      <PbmFact summary={summary} />
      <StorageFact summary={summary} />
      <LastBackupFact summary={summary} />
      <ScheduleFact
        clusterId={summary.cluster_id}
        clusterName={clusterName ?? 'cluster'}
      />
    </Box>
    {installedElsewhere(summary) && (
      <Alert severity="info" data-testid="om-pbm-elsewhere">
        {copy.external}
      </Alert>
    )}
    <RecentBackups clusterId={summary.cluster_id} />
  </Stack>
);

/** The cluster's backup state, actions and newest backups, or why it has none; needs a RowDialogHost. */
export const ClusterBackup = ({ cluster }: { cluster: OmClusterRow }) => {
  const { data, isError } = useClusterPbmSummaries();
  const summary = pbmSummaryOf(cluster.om_cluster_id, pbmByClusterId(data));
  const clusterName = cluster.cluster_name ?? null;
  const { hash } = useLocation();
  const section = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (hash === `#${CLUSTER_BACKUP_SECTION}`) {
      section.current?.scrollIntoView({ block: 'start' });
    }
  }, [hash]);
  return (
    <Paper
      ref={section}
      id={CLUSTER_BACKUP_SECTION}
      variant="outlined"
      sx={{ p: 2 }}
      data-testid="om-cluster-backup"
    >
      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="center"
        gap={1}
        flexWrap="wrap"
        sx={{ mb: 2 }}
      >
        <SectionHeader title={copy.title} caption={copy.caption} sx={{}} />
        {summary && (
          <BackupActions summary={summary} clusterName={clusterName} />
        )}
      </Stack>
      {!cluster.om_cluster_id ? (
        <Typography variant="body2" color="text.secondary">
          {copy.notManaged}
        </Typography>
      ) : summary ? (
        <BackupPanel summary={summary} clusterName={clusterName} />
      ) : (
        <Unavailable
          reason={isError ? 'backup_unavailable' : 'backup_pending'}
        />
      )}
    </Paper>
  );
};
