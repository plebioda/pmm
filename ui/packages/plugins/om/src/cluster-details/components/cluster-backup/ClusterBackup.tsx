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
import Paper from '@mui/material/Paper';
import Typography from '@mui/material/Typography';
import { ClusterBackupCell } from '../../../fleet-clusters-tab/components/cluster-backup-cell';
import {
  pbmByClusterId,
  pbmSummaryOf,
  useClusterPbmSummaries,
} from '../../../pbmHooks';
import type { OmClusterRow } from '../../../types';
import { Messages } from '../../ClusterDetails.messages';
import { SectionHeader } from '../section-header';

const { backup: copy } = Messages;

/** The cluster's backup state and controls, as its row in Fleet shows them; needs a RowDialogHost. */
export const ClusterBackup = ({ cluster }: { cluster: OmClusterRow }) => {
  const { data, isError } = useClusterPbmSummaries();
  const summary = pbmSummaryOf(cluster.om_cluster_id, pbmByClusterId(data));
  return (
    <Paper variant="outlined" sx={{ p: 2 }} data-testid="om-cluster-backup">
      <SectionHeader title={copy.title} caption={copy.caption} />
      {cluster.om_cluster_id ? (
        <ClusterBackupCell
          cluster={{ ...cluster, pbm_summary: summary }}
          pbmFailed={isError}
        />
      ) : (
        <Typography variant="body2" color="text.secondary">
          {copy.notManaged}
        </Typography>
      )}
    </Paper>
  );
};
