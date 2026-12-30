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

import type { ChipProps } from '@mui/material';
import { SCHEDULE_STATE_TEXT, scheduleChips } from '../../../backupSchedule';
import {
  PBM_STATE_COLOR,
  PBM_STATE_LABEL,
  PBM_STATE_ORDER,
  pbmConfigureChip,
} from '../../../constants';
import { pbmConfigureReason } from '../../../pbmHooks';
import { pbmOutsidePmm } from '../../../pbmOwnership';
import { restoreChips } from '../../../restores';
import type {
  OmBackupScheduleState,
  OmOperation,
  OmPbmState,
  OmPbmSummary,
} from '../../../types';
import { Messages } from '../../FleetClustersTab.messages';

const TEXT = Messages.backup;

/**
 * A managed cluster's backup state on the Fleet: PBM's own; outside PMM for a PBM that PMM does not own; once
 * PBM is configured, unscheduled while no policy takes backups of it, else Active once its storage has a backup.
 */
export type FleetBackupState =
  | OmPbmState
  | 'outside'
  | 'unscheduled'
  | 'active';

/** Worst first: the order the Backup filter offers and the Backup column sorts by. */
const FLEET_BACKUP_STATE_ORDER: FleetBackupState[] = [
  ...PBM_STATE_ORDER.flatMap((state): FleetBackupState[] =>
    state === 'read' ? ['unscheduled', state] : [state]
  ),
  'outside',
  'active',
];

const STATE_LABEL: Record<'outside' | 'unscheduled' | 'active', string> = {
  outside: TEXT.outside,
  unscheduled: TEXT.unscheduled,
  active: TEXT.active,
};

const stateLabel = (state: FleetBackupState): string =>
  state in STATE_LABEL
    ? STATE_LABEL[state as keyof typeof STATE_LABEL]
    : PBM_STATE_LABEL[state as OmPbmState];

/** Schedule states in which backups run, are held only for a restore, or could not be told. */
const SCHEDULED: OmBackupScheduleState[] = [
  'BACKUP_SCHEDULE_STATE_ACTIVE',
  'BACKUP_SCHEDULE_STATE_HELD',
  'BACKUP_SCHEDULE_STATE_UNSPECIFIED',
];

export const FLEET_BACKUP_STATE_OPTIONS = FLEET_BACKUP_STATE_ORDER.map(
  (state) => ({ value: state, label: stateLabel(state) })
);

/** A cluster's backup state on the Fleet; none for a cluster without a backup summary. */
export const fleetBackupState = (
  summary: OmPbmSummary | undefined
): FleetBackupState | undefined => {
  if (!summary) {
    return undefined;
  }
  const state = summary.state in PBM_STATE_LABEL ? summary.state : 'unknown';
  if (
    (state === 'read' || state === 'not_configured') &&
    pbmOutsidePmm(summary)
  ) {
    return 'outside';
  }
  if (state !== 'read') {
    return state;
  }
  if (summary.schedule && !SCHEDULED.includes(summary.schedule.state)) {
    return 'unscheduled';
  }
  return summary.backup_count > 0 ? 'active' : state;
};

/** A state's sort rank, worst first. */
export const fleetBackupStateRank = (state: FleetBackupState): number =>
  FLEET_BACKUP_STATE_ORDER.indexOf(state);

export interface FleetBackupBadge {
  label: string;
  color: ChipProps['color'];
  title?: string;
}

const OUTSIDE_BADGE: FleetBackupBadge = {
  label: TEXT.outside,
  color: 'default',
  title: TEXT.outsideTitle,
};

/**
 * The one badge the Fleet shows for a managed cluster's backups: the most pressing of its restore, its backup
 * settings, a stale read and its scheduled backups' errors, else its state.
 */
export const fleetBackupBadge = (
  summary: OmPbmSummary,
  openRestore: OmOperation | undefined,
  canOpen: boolean
): FleetBackupBadge => {
  const [restore] = restoreChips(summary, openRestore);
  if (restore) {
    return restore;
  }
  if (fleetBackupState(summary) === 'outside') {
    return OUTSIDE_BADGE;
  }
  const configure = summary.configure
    ? pbmConfigureChip(summary.configure)
    : undefined;
  if (configure) {
    return {
      ...configure,
      title: pbmConfigureReason(summary.configure) || configure.title,
    };
  }
  if (summary.stale) {
    return { label: TEXT.stale, color: 'warning', title: TEXT.staleTitle };
  }
  const scheduleError = scheduleChips(summary.schedule, canOpen).find(
    (chip) => chip.color === 'error'
  );
  if (scheduleError) {
    return scheduleError;
  }
  const state = fleetBackupState(summary) ?? 'unknown';
  switch (state) {
    case 'active':
      return { label: stateLabel(state), color: 'success' };
    case 'outside':
      return OUTSIDE_BADGE;
    case 'unscheduled': {
      const why = summary.schedule?.state ?? 'BACKUP_SCHEDULE_STATE_NO_POLICY';
      return why === 'BACKUP_SCHEDULE_STATE_PAUSED'
        ? {
            label: TEXT.paused,
            color: 'default',
            title: SCHEDULE_STATE_TEXT[why],
          }
        : {
            label: stateLabel(state),
            color: 'warning',
            title: SCHEDULE_STATE_TEXT[why],
          };
    }
    case 'read':
      return { label: stateLabel(state), color: 'info', title: TEXT.noBackup };
    case 'unreadable':
      return {
        label: stateLabel(state),
        color: PBM_STATE_COLOR[state],
        title: summary.reason || undefined,
      };
    default:
      return { label: stateLabel(state), color: PBM_STATE_COLOR[state] };
  }
};
