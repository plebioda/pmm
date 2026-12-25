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
import { Alert, Box, Button, Stack, Typography } from '@mui/material';
import { AdminAction } from './AdminAction';
import { OmError } from './OmError';
import { HostCommand } from './HostCommand';
import { STANDING_GRANT_COMMAND } from '../permissions/Permissions.utils';
import { useResumeOperation } from '../operationHooks';
import type { OmOperation, OmPermissionRequest } from '../types';

/** How the panel names an operation kind's work; a kind without a standing grant gets no hint. */
const KIND_WORDING: Record<
  string,
  { noun: string; untouched: string; standing: boolean }
> = {
  install: {
    noun: 'install',
    untouched: 'Nothing has been installed.',
    standing: true,
  },
  uninstall: {
    noun: 'uninstall',
    untouched: 'Nothing has been removed.',
    standing: false,
  },
};

const HostRequest = ({
  request,
  noun,
  standing,
}: {
  request: OmPermissionRequest;
  noun: string;
  standing: boolean;
}) => (
  <Stack gap={1}>
    <Typography variant="subtitle2">
      {request.host}
      {request.missing_groups?.length
        ? ` - needs ${request.missing_groups.join(', ')}`
        : ''}
    </Typography>
    <Typography variant="body2" color="text.secondary">
      Approve this {noun} only. The command shows each action PMM asks for
      before it grants anything
      {request.expires_at
        ? `; the code works until ${new Date(request.expires_at).toLocaleString()}`
        : ''}
      .
    </Typography>
    <HostCommand command={`sudo pmm-operations approve ${request.code}`} />
    {standing && (
      <>
        <Typography variant="body2" color="text.secondary">
          Or let installs on this host go ahead for a while:
        </Typography>
        <HostCommand command={STANDING_GRANT_COMMAND} />
      </>
    )}
  </Stack>
);

/**
 * What an operation waiting on its hosts' permissions needs: per host, the command a host admin
 * runs to approve it, and a Re-check that asks the hosts again at once.
 */
export const PermissionsNeeded = ({
  operation,
}: {
  operation: OmOperation;
}) => {
  const wording = KIND_WORDING[operation.kind] ?? {
    noun: 'operation',
    untouched: 'Nothing has changed on the hosts.',
    standing: false,
  };
  const resume = useResumeOperation();
  const requests = operation.permission_requests ?? [];
  return (
    <Stack gap={2} sx={{ p: 2 }}>
      <Alert severity="warning">
        This {wording.noun} waits for a host admin to allow the root work it
        needs. {wording.untouched} PMM checks again every 30 seconds to 2
        minutes, or now with Re-check.
      </Alert>
      {requests.map((request) => (
        <HostRequest
          key={request.node_id}
          request={request}
          noun={wording.noun}
          standing={wording.standing}
        />
      ))}
      {resume.error && (
        <OmError
          placement="action"
          title="Could not re-check"
          messages={resume.error.message}
        />
      )}
      <Box>
        <AdminAction>
          <Button
            variant="outlined"
            disabled={resume.isPending}
            onClick={() =>
              resume.mutate({
                operationId: operation.id,
                version: operation.version,
              })
            }
          >
            Re-check
          </Button>
        </AdminAction>
      </Box>
    </Stack>
  );
};
