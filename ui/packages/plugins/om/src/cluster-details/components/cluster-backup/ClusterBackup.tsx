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
import Divider from '@mui/material/Divider';
import Link from '@mui/material/Link';
import MenuItem from '@mui/material/MenuItem';
import Paper from '@mui/material/Paper';
import Stack from '@mui/material/Stack';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import { useAuth } from '@pmm-extensions/api';
import { formatTimestamp } from '@pmm-extensions/framework';
import { useClusterBackups } from '../../../backupHooks';
import { policyPath } from '../../../backupPolicies';
import {
  useBackupPolicies,
  useBackupSchedule,
} from '../../../backupPolicyHooks';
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
  BACKUP_STATUS_COLOR,
  BACKUP_STATUS_LABEL,
  backupAgents,
  isFailedRestore,
  openPbmOperation,
  openRestoreOf,
  restoreRefusal,
  storageText,
} from '../../../backups';
import { AllowWritesDialog } from '../../../components/AllowWritesDialog';
import { BackupBadge } from '../../../components/BackupBadge';
import { ScheduleChips } from '../../../components/BackupScheduleDialog';
import { BackupsDialog } from '../../../components/BackupsDialog';
import { BackupSettingsDialog } from '../../../components/BackupSettingsDialog';
import {
  ClusterRestoreChips,
  ClusterRestoreNotices,
} from '../../../components/ClusterRestoreState';
import { MarkRepairedDialog } from '../../../components/MarkRepairedDialog';
import {
  BUSY_TITLE,
  LAST_RESTORE,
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
import { RestoreDialog } from '../../../components/RestoreDialog';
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
import { useRestore } from '../../../restoreHooks';
import { pbmOutsidePmm } from '../../../pbmOwnership';
import { partlyRestoredOf } from '../../../restores';
import { useOmAdminSettings, useOmSettings } from '../../../settingsHooks';
import type {
  OmBackup,
  OmBackupPolicy,
  OmClusterRow,
  OmPbmSummary,
} from '../../../types';
import { useOmBase } from '../../../useOmBase';
import { Messages } from '../../ClusterDetails.messages';
import { SectionHeader } from '../section-header';
import { ClusterPolicyChoice } from './ClusterPolicyChoice';

const { backup: copy } = Messages;

const RECENT_PAGE = { pageIndex: 0, pageSize: 5 };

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
/** What took a backup: the rule and policy of a scheduled one, else on demand or found in storage. */
const BackupOrigin = ({
  backup,
  policies,
}: {
  backup: OmBackup;
  policies: OmBackupPolicy[] | undefined;
}) => {
  const base = useOmBase();
  switch (backup.origin) {
    case 'BACKUP_ORIGIN_ON_DEMAND':
      return <>{copy.onDemand}</>;
    case 'BACKUP_ORIGIN_FOUND':
      return <>{copy.found}</>;
    case 'BACKUP_ORIGIN_SCHEDULED': {
      const policy = policies?.find((candidate) =>
        candidate.rules?.some((rule) => rule.rule_id === backup.rule_id)
      );
      if (!backup.rule_name) {
        return <>{copy.scheduled}</>;
      }
      return policy ? (
        <>
          {copy.ruleOfPolicy(backup.rule_name)}
          <Link
            component={RouterLink}
            to={policyPath(base, policy.name)}
            aria-label={copy.openPolicy(policy.name)}
          >
            {policy.name}
          </Link>
        </>
      ) : (
        <>{copy.rule(backup.rule_name)}</>
      );
    }
    default:
      return null;
  }
};

/** Why a backup of the cluster cannot be restored now, as the Backups dialog judges it; empty when it can. */
const useRestoreRefusal = (summary: OmPbmSummary) => {
  const clusterId = summary.cluster_id;
  const settings = useOmSettings({ cluster_id: clusterId });
  const operations = useOmOperations();
  const openRestore = openRestoreOf(operations.data, clusterId);
  const { restore: failedRestore } = useRestore(
    openRestore && isFailedRestore(openRestore) ? openRestore.id : null,
    openRestore,
    'list'
  );
  return (backup: OmBackup) =>
    restoreRefusal(backup, {
      summary,
      settings: settings.data,
      operations: operations.data,
      clusterId,
      failedRestore,
    });
};

const RecentBackups = ({
  summary,
  clusterName,
  restorable,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
  /** Whether PMM restores on this cluster; it restores only where it owns PBM. */
  restorable: boolean;
}) => {
  const clusterId = summary.cluster_id;
  const { canMutate } = useAuth();
  const dialog = useRowDialog();
  const policies = useBackupPolicies();
  const refusalOf = useRestoreRefusal(summary);
  const { data, isPending, isError } = useClusterBackups(
    clusterId,
    RECENT_PAGE
  );
  const restore = (backup: OmBackup) =>
    dialog.open(
      <RestoreDialog
        clusterId={clusterId}
        clusterName={clusterName}
        backup={backup}
        onChooseBackup={() =>
          dialog.open(
            <BackupsDialog
              clusterId={clusterId}
              clusterName={clusterName}
              choosing
              onClose={dialog.close}
            />
          )
        }
        onClose={dialog.close}
      />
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
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ minWidth: 64 }}
            >
              {formatBytes(backup.size_bytes)}
            </Typography>
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ minWidth: 260 }}
              data-testid="om-backup-origin"
            >
              <BackupOrigin backup={backup} policies={policies.data} />
            </Typography>
            {canMutate && restorable && (
              <ActionButton
                label={copy.restore}
                ariaLabel={copy.restoreBackup(backup.name)}
                primary={false}
                refusal={refusalOf(backup)}
                onClick={() => restore(backup)}
              />
            )}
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
  ariaLabel,
  refusal,
  primary,
  onClick,
}: {
  label: string;
  ariaLabel?: string;
  refusal: string;
  primary: boolean;
  onClick: () => void;
}) => (
  <Tooltip title={refusal} disableInteractive>
    <Box component="span">
      <Button
        size="small"
        aria-label={ariaLabel}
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

/** The cluster's pressing backup actions as buttons; its backups, last restore, settings and rarer actions in a menu. */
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
  const rare = offered.filter(
    (item) =>
      !item.reopen &&
      (item.action === 'uninstall' || (item.action === 'configure' && !toApply))
  );
  const lastRestore = offered.find(
    (item) => item.reopen && item.label === LAST_RESTORE
  );
  const inline = offered.filter(
    (item) => !rare.includes(item) && item !== lastRestore
  );
  const count = summary.read_at ? ` (${summary.backup_count})` : '';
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
      <RowOverflowMenu label={copy.more}>
        {(close) => [
          <MenuItem
            key="backups"
            onClick={() => {
              dialog.open(
                <BackupsDialog
                  clusterId={summary.cluster_id}
                  clusterName={clusterName}
                  onClose={dialog.close}
                />
              );
              close();
            }}
          >
            {copy.backups(count)}
          </MenuItem>,
          lastRestore && (
            <MenuItem
              key="last-restore"
              onClick={() => {
                open(lastRestore);
                close();
              }}
            >
              {lastRestore.label}
            </MenuItem>
          ),
          <MenuItem
            key="settings"
            onClick={() => {
              dialog.open(
                <BackupSettingsDialog
                  clusterId={summary.cluster_id}
                  clusterName={clusterName}
                  onClose={dialog.close}
                />
              );
              close();
            }}
          >
            {copy.settings}
          </MenuItem>,
          rare.length > 0 && <Divider key="divider" />,
          ...rare.map((item) => (
            <GatedMenuItem
              key={item.label}
              label={item.label}
              refusal={busy ? BUSY_TITLE : ''}
              onClick={() => {
                open(item);
                close();
              }}
            />
          )),
        ]}
      </RowOverflowMenu>
    </Stack>
  );
};

/** What a restore left on the cluster, with the way out of it, outside the menu, as applications may be down. */
const RestoreNotices = ({
  summary,
  clusterName,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
}) => {
  const operations = useOmOperations();
  const dialog = useRowDialog();
  const clusterId = summary.cluster_id;
  const target = { clusterId, clusterName, onClose: dialog.close };
  const allowWrites = () => dialog.open(<AllowWritesDialog {...target} />);
  return (
    <ClusterRestoreNotices
      summary={summary}
      open={openPbmOperation(operations.data, clusterId)}
      openRestore={openRestoreOf(operations.data, clusterId)}
      onRestore={() => dialog.open(<BackupsDialog {...target} choosing />)}
      onMarkRepaired={() =>
        dialog.open(
          <MarkRepairedDialog
            {...target}
            phrase={summary.mark_repaired_phrase ?? ''}
            writesBlocked={!!summary.writes_blocked_since}
            mayStillRun={partlyRestoredOf(summary) === 'maybe'}
            onAllowWrites={allowWrites}
          />
        )
      }
      onAllowWrites={allowWrites}
    />
  );
};

const BackupPanel = ({
  summary,
  clusterName,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
}) => {
  // PMM neither configures nor schedules a PBM it does not own, so its settings would mislead.
  const outside = pbmOutsidePmm(summary);
  return (
    <Stack gap={2}>
      {outside && (
        <Alert severity="info" data-testid="om-pbm-elsewhere">
          {copy.external}
        </Alert>
      )}
      <Stack direction="row" gap={1} flexWrap="wrap">
        <ClusterRestoreChips summary={summary} />
        {!outside && (
          <ScheduleChips
            clusterId={summary.cluster_id}
            clusterName={clusterName}
            schedule={summary.schedule}
          />
        )}
      </Stack>
      <RestoreNotices summary={summary} clusterName={clusterName} />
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
        {!outside && <StorageFact summary={summary} />}
        <LastBackupFact summary={summary} />
        {!outside && (
          <ScheduleFact
            clusterId={summary.cluster_id}
            clusterName={clusterName ?? 'cluster'}
          />
        )}
      </Box>
      <RecentBackups
        summary={summary}
        clusterName={clusterName}
        restorable={!outside}
      />
    </Stack>
  );
};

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
