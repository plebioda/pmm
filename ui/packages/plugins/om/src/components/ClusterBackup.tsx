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

import { Box, Stack, Typography } from '@mui/material';
import { Age } from './Age';
import { BackupBadge } from './BackupBadge';
import type { OmPbmSummary } from '../types';

const Field = ({ label, value }: { label: string; value: string }) => (
  <Stack direction="row" columnGap={0.75} alignItems="baseline">
    <Typography variant="caption" color="text.secondary">
      {label}
    </Typography>
    <Typography variant="body2">{value}</Typography>
  </Stack>
);

/** A member whose backup agent is not healthy, named so the detail can list it. */
const agentIssues = (summary: OmPbmSummary): string[] =>
  (summary.agents ?? [])
    .filter((agent) => !agent.ok || agent.storage_error)
    .map((agent) =>
      agent.storage_error
        ? `${agent.host}: storage error`
        : `${agent.host}: agent not ready`
    );

/**
 * The expanded row's backup section: a managed cluster's Percona Backup for MongoDB
 * posture; a monitored cluster, which has no summary, shows nothing.
 */
export const ClusterBackup = ({ summary }: { summary?: OmPbmSummary }) => {
  if (!summary) {
    return null;
  }
  const issues = agentIssues(summary);
  return (
    <Box sx={{ px: 2, pt: 2 }} data-testid="om-cluster-backup">
      <Stack
        direction="row"
        alignItems="center"
        columnGap={1.5}
        flexWrap="wrap"
      >
        <Typography variant="subtitle2">Backup</Typography>
        <BackupBadge summary={summary} />
        {summary.state === 'read' ? (
          <>
            {summary.storage_type ? (
              <Field label="Storage" value={summary.storage_type} />
            ) : null}
            <Field label="Backups" value={String(summary.backup_count)} />
            {summary.last_backup ? (
              <Field
                label="Last"
                value={`${summary.last_backup.name} (${summary.last_backup.status})`}
              />
            ) : null}
            {summary.pitr ? (
              <Field
                label="PITR"
                value={
                  summary.pitr.running
                    ? 'running'
                    : summary.pitr.configured
                      ? 'configured'
                      : 'off'
                }
              />
            ) : null}
            {summary.read_at ? (
              <Stack direction="row" columnGap={0.75} alignItems="baseline">
                <Typography variant="caption" color="text.secondary">
                  Read
                </Typography>
                <Age value={summary.read_at} />
              </Stack>
            ) : null}
          </>
        ) : null}
        {summary.reason && summary.state !== 'read' ? (
          <Field label="Reason" value={summary.reason} />
        ) : null}
      </Stack>
      {issues.length ? (
        <Typography
          variant="caption"
          color="warning.main"
          component="div"
          sx={{ mt: 0.5 }}
        >
          {issues.join('; ')}
        </Typography>
      ) : null}
    </Box>
  );
};
