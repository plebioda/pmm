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

import { ClusterBackupControls } from '../../../components/ClusterBackupControls';
import { Unavailable } from '../../../components/Unavailable';
import type { OmClusterRow } from '../../../types';

/** A managed cluster's backup state and controls, an unavailable marker while the summary is absent, or "not managed" for a monitored cluster. */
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
    return (
      <ClusterBackupControls
        summary={cluster.pbm_summary}
        clusterName={cluster.cluster_name ?? null}
      />
    );
  }
  return (
    <Unavailable reason={pbmFailed ? 'backup_unavailable' : 'backup_pending'} />
  );
};
