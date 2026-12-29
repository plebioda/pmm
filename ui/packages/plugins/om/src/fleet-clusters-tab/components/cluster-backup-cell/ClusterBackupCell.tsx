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

import { Link as RouterLink } from 'react-router-dom';
import Chip from '@mui/material/Chip';
import Tooltip from '@mui/material/Tooltip';
import { useAuth } from '@pmm-extensions/api';
import { openRestoreOf } from '../../../backups';
import { Unavailable } from '../../../components/Unavailable';
import { CLUSTER_BACKUP_SECTION, clusterPath } from '../../../constants';
import { useOmOperations } from '../../../operationHooks';
import type { OmClusterRow, OmPbmSummary } from '../../../types';
import { useOmBase } from '../../../useOmBase';
import { Messages } from '../../FleetClustersTab.messages';
import { clusterDisplayName } from '../../FleetClustersTab.utils';
import { fleetBackupBadge } from './ClusterBackupCell.utils';

const BackupBadgeLink = ({
  cluster,
  summary,
}: {
  cluster: OmClusterRow;
  summary: OmPbmSummary;
}) => {
  const base = useOmBase();
  const { canMutate } = useAuth();
  const operations = useOmOperations();
  const badge = fleetBackupBadge(
    summary,
    openRestoreOf(operations.data, summary.cluster_id),
    canMutate
  );
  return (
    <Tooltip title={badge.title ?? ''}>
      <Chip
        component={RouterLink}
        to={`${clusterPath(base, cluster.id)}#${CLUSTER_BACKUP_SECTION}`}
        clickable
        size="small"
        variant="outlined"
        color={badge.color}
        label={badge.label}
        aria-label={Messages.backup.open(
          clusterDisplayName(cluster),
          badge.label
        )}
        data-testid="om-cluster-backup-state"
      />
    </Tooltip>
  );
};

/** A managed cluster's backup state as a link to its page's backup section, an unavailable marker while the summary is absent, or "not managed" for a monitored cluster. */
export const ClusterBackupCell = ({
  cluster,
  pbmFailed,
}: {
  cluster: OmClusterRow;
  /** Whether the summary read failed, so an absent summary reads as unavailable, not pending. */
  pbmFailed: boolean;
}) => {
  if (!cluster.om_cluster_id) {
    return <Unavailable reason="not_managed" />;
  }
  if (cluster.pbm_summary) {
    return <BackupBadgeLink cluster={cluster} summary={cluster.pbm_summary} />;
  }
  return (
    <Unavailable reason={pbmFailed ? 'backup_unavailable' : 'backup_pending'} />
  );
};
