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

import { describe, expect, it } from 'vitest';
import type { OmOperation, OmPbmSummary } from '../../../types';
import {
  FLEET_BACKUP_STATE_OPTIONS,
  fleetBackupBadge,
  fleetBackupState,
} from './ClusterBackupCell.utils';

const summary = (over: Partial<OmPbmSummary> = {}): OmPbmSummary =>
  ({
    cluster_id: 'c-1',
    state: 'read',
    reason: '',
    storage_type: 's3',
    backup_count: 2,
    stale: false,
    configure: { state: 'applied', operation_id: 'op-1' },
    schedule: { state: 'BACKUP_SCHEDULE_STATE_ACTIVE' },
    installed_by_operations: true,
    backup_owner: 'operations',
    ...over,
  }) as OmPbmSummary;

const outside = { installed_by_operations: false, backup_owner: '' };

const restore = (status: OmOperation['status']) =>
  ({ id: 'op-r', kind: 'restore_run', status }) as OmOperation;

const badge = (over: Partial<OmPbmSummary>, openRestore?: OmOperation) =>
  fleetBackupBadge(summary(over), openRestore, true);

describe('fleetBackupState', () => {
  it.each([
    [{ backup_count: 2 }, 'active'],
    [{ backup_count: 0 }, 'read'],
    [{ schedule: { state: 'BACKUP_SCHEDULE_STATE_NO_POLICY' } }, 'unscheduled'],
    [
      { backup_count: 0, schedule: { state: 'BACKUP_SCHEDULE_STATE_PAUSED' } },
      'unscheduled',
    ],
    [{ schedule: { state: 'BACKUP_SCHEDULE_STATE_HELD' } }, 'active'],
    [{ schedule: null }, 'active'],
    [
      {
        state: 'not_configured',
        schedule: { state: 'BACKUP_SCHEDULE_STATE_NOT_CONFIGURED' },
      },
      'not_configured',
    ],
    [{ state: 'not_configured', backup_count: 3 }, 'not_configured'],
    [{ state: 'later' }, 'unknown'],
    [
      {
        ...outside,
        schedule: { state: 'BACKUP_SCHEDULE_STATE_NOT_CONFIGURED' },
      },
      'outside',
    ],
    [{ ...outside, state: 'not_configured' }, 'outside'],
    [{ ...outside, state: 'unreadable' }, 'unreadable'],
    [{ installed_by_operations: false }, 'active'],
    [{ backup_owner: '' }, 'active'],
  ] as [Partial<OmPbmSummary>, string][])('reads %o as %s', (over, state) => {
    expect(fleetBackupState(summary(over))).toBe(state);
  });

  it('has no state for a cluster without a summary', () => {
    expect(fleetBackupState(undefined)).toBeUndefined();
  });

  it('offers No scheduled backups after the PBM problems, and PBM outside PMM before Active', () => {
    expect(
      FLEET_BACKUP_STATE_OPTIONS.map(({ value }) => value).slice(-4)
    ).toEqual(['unscheduled', 'read', 'outside', 'active']);
  });

  it('offers Active last, after every other state', () => {
    expect(FLEET_BACKUP_STATE_OPTIONS.at(-1)).toEqual({
      value: 'active',
      label: 'Active',
    });
  });
});

describe('fleetBackupBadge', () => {
  it('says PMM takes no backups of a PBM it does not own, whatever its schedule says', () => {
    expect(
      badge({
        ...outside,
        schedule: { state: 'BACKUP_SCHEDULE_STATE_NOT_CONFIGURED' },
      })
    ).toEqual({
      label: 'PBM outside PMM',
      color: 'default',
      title:
        'PBM runs on this cluster, but PMM did not install it, so PMM takes no backups of it.',
    });
  });

  it.each([
    ['configured with backups', {}, 'Active', 'success'],
    ['configured without one', { backup_count: 0 }, 'Configured', 'info'],
    [
      'without PBM',
      { state: 'not_installed', configure: null },
      'No agent',
      'default',
    ],
    [
      'with settings PBM lacks',
      { configure: { state: 'pending_apply', operation_id: '' } },
      'Settings not applied',
      'warning',
    ],
    ['on a stale read', { stale: true }, 'Stale', 'warning'],
    [
      'with a rule that could not be read',
      {
        schedule: {
          state: 'BACKUP_SCHEDULE_STATE_ACTIVE',
          unreadable_rules: 1,
        },
      },
      'Rule not read',
      'error',
    ],
    [
      'with its scheduled backups paused',
      { schedule: { state: 'BACKUP_SCHEDULE_STATE_PAUSED' } },
      'Backups paused',
      'default',
    ],
    [
      'that no policy backs up',
      { schedule: { state: 'BACKUP_SCHEDULE_STATE_NO_POLICY' } },
      'No scheduled backups',
      'warning',
    ],
    [
      'whose policy is off',
      { schedule: { state: 'BACKUP_SCHEDULE_STATE_POLICY_OFF' } },
      'No scheduled backups',
      'warning',
    ],
  ] as [string, Partial<OmPbmSummary>, string, string][])(
    'badges a cluster %s',
    (_, over, label, color) => {
      expect(badge(over)).toMatchObject({ label, color });
    }
  );

  it('puts a restore before everything else', () => {
    const settingsLacking = {
      stale: true,
      configure: { state: 'pending_apply' as const, operation_id: '' },
    };
    expect(
      badge({
        ...settingsLacking,
        partly_restored_since: '2026-12-29T10:00:00Z',
      })
    ).toMatchObject({ label: 'Partly restored', color: 'error' });
    expect(badge(settingsLacking, restore('running'))).toMatchObject({
      label: 'Restoring',
      color: 'info',
    });
  });

  it('puts the backup settings before a stale read', () => {
    expect(
      badge({
        stale: true,
        configure: { state: 'applying', operation_id: 'op-2' },
      })
    ).toMatchObject({ label: 'Applying' });
  });

  it('says why no backup of the cluster is scheduled', () => {
    expect(
      badge({ schedule: { state: 'BACKUP_SCHEDULE_STATE_NO_POLICY' } }).title
    ).toBe(
      'This cluster has no backup policy, so PMM takes no scheduled backups of it.'
    );
  });

  it('says why PBM could not be read', () => {
    expect(
      badge({ state: 'unreadable', reason: 'no agent answered' })
    ).toMatchObject({ label: 'Unreadable', title: 'no agent answered' });
  });
});
