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

import { Box, IconButton, Stack } from '@mui/material';
import CheckIcon from '@mui/icons-material/Check';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import { useCopyToClipboard } from '@pmm-extensions/framework';

/** One command a host admin runs, with a copy button. */
export const HostCommand = ({ command }: { command: string }) => {
  const clipboard = useCopyToClipboard();
  const label = clipboard.copied ? 'Copied' : 'Copy command';
  return (
    <Stack
      direction="row"
      alignItems="center"
      gap={1}
      sx={{
        fontFamily: 'monospace',
        bgcolor: 'action.hover',
        borderRadius: 1,
        px: 1.5,
        py: 0.5,
      }}
    >
      <Box component="code" sx={{ flex: 1, wordBreak: 'break-all' }}>
        {command}
      </Box>
      <IconButton
        size="small"
        aria-label={label}
        title={label}
        color={clipboard.failed ? 'error' : undefined}
        onClick={() => void clipboard.copy(command)}
      >
        {clipboard.copied ? (
          <CheckIcon color="success" fontSize="small" />
        ) : (
          <ContentCopyIcon fontSize="small" />
        )}
      </IconButton>
    </Stack>
  );
};
