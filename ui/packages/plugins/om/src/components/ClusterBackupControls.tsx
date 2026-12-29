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

import Stack from '@mui/material/Stack';
import { unencryptedPbmMembers } from '../pbmHooks';
import type { OmPbmSummary } from '../types';
import { BackupBadge } from './BackupBadge';
import { ScheduleChips } from './BackupScheduleDialog';
import { BackupsButton, BackupsDialog } from './BackupsDialog';
import { BackupSettingsButton } from './BackupSettingsDialog';
import { ClusterRestoreChips } from './ClusterRestoreState';
import { PbmActions } from './PbmActions';
import { PbmAtRestIcon } from './PbmNotices';

/** A managed cluster's backup state and controls: restore and schedule chips, the PBM badge, its backups, settings and actions; needs a RowDialogHost. */
export const ClusterBackupControls = ({
  summary,
  clusterName,
}: {
  summary: OmPbmSummary;
  clusterName: string | null;
}) => (
  <Stack gap={0.5}>
    <ClusterRestoreChips summary={summary} />
    <ScheduleChips
      clusterId={summary.cluster_id}
      clusterName={clusterName}
      schedule={summary.schedule}
    />
    <Stack direction="row" alignItems="center" gap={0.5}>
      <BackupBadge summary={summary} />
      <PbmAtRestIcon members={unencryptedPbmMembers(summary)} />
      <BackupsButton summary={summary} clusterName={clusterName} />
      <BackupSettingsButton
        clusterId={summary.cluster_id}
        clusterName={clusterName}
      />
      <PbmActions
        summary={summary}
        clusterName={clusterName}
        renderBackups={(onClose) => (
          <BackupsDialog
            clusterId={summary.cluster_id}
            clusterName={clusterName}
            choosing
            onClose={onClose}
          />
        )}
      />
    </Stack>
  </Stack>
);
