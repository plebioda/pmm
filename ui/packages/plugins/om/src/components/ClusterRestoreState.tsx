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

import {
  Alert,
  Box,
  Button,
  Chip,
  Stack,
  Tooltip,
  Typography,
} from '@mui/material';
import { useAuth } from '@pmm-extensions/api';
import { AlertButton } from './AlertButton';
import { CommandField } from './CommandField';
import { OmError } from './OmError';
import { ALLOW_WRITES, isFailedRestore, openRestoreOf } from '../backups';
import { exactTime } from '../format';
import { useOmOperations } from '../operationHooks';
import {
  BLOCKED_ELSEWHERE,
  RESTART_AGENTS,
  WRITE_BLOCK_EFFECT,
  isRestoring,
  partlyRestoredOf,
  restoreChips,
} from '../restores';
import type { OmOperation, OmPbmSummary } from '../types';

/** Lifts a write block without PMM, as pmm-managed names it. */
const ALLOW_WRITES_COMMAND =
  'db.adminCommand({ setUserWriteBlockMode: 1, global: false })';

const LiftByHand = ({
  intro,
  openRestore,
}: {
  intro: string;
  openRestore: OmOperation | undefined;
}) => (
  <>
    {isFailedRestore(openRestore) && (
      <Typography variant="body2" sx={{ mt: 1 }}>
        Do not lift it while a restore may still run. First click{' '}
        <strong>Resume</strong> in the failed restore, or restart pbm-agent on
        every member that holds data.
      </Typography>
    )}
    <Typography variant="body2" sx={{ mt: 1, mb: 0.5 }}>
      {intro}
    </Typography>
    <CommandField command={ALLOW_WRITES_COMMAND} />
  </>
);

/** Why a partly restored cluster cannot be marked as repaired now, else empty. */
const repairRefusalOf = (openRestore: OmOperation | undefined): string => {
  if (!openRestore) {
    return '';
  }
  return openRestore.status === 'failed'
    ? 'Abandon the failed restore first.'
    : 'A restore of this cluster is open.';
};

/** What a restore did to a cluster, as chips for its row; none for a cluster without one. */
export const ClusterRestoreChips = ({ summary }: { summary: OmPbmSummary }) => {
  const operations = useOmOperations();
  const chips = restoreChips(
    summary,
    openRestoreOf(operations.data, summary.cluster_id)
  );
  if (chips.length === 0) {
    return null;
  }
  return (
    <Stack direction="row" sx={{ gap: 0.5, flexWrap: 'wrap' }}>
      {chips.map(({ label, color, title, variant, testId }) => {
        const chip = (
          <Chip
            key={testId}
            tabIndex={title ? 0 : undefined}
            size="small"
            variant={variant}
            color={color}
            label={label}
            data-testid={testId}
          />
        );
        return title ? (
          <Tooltip key={testId} describeChild title={title}>
            {chip}
          </Tooltip>
        ) : (
          chip
        );
      })}
    </Stack>
  );
};

/** What a restore left behind on a cluster, above its backups. */
export const ClusterRestoreNotices = ({
  summary,
  open,
  openRestore,
  onRestore,
  onMarkRepaired,
  onAllowWrites,
}: {
  summary: OmPbmSummary | undefined;
  /** The backup-agent operation at work. */
  open: OmOperation | undefined;
  /** The open restore, which can wait behind the operation at work. */
  openRestore: OmOperation | undefined;
  onRestore: () => void;
  onMarkRepaired: () => void;
  onAllowWrites: () => void;
}) => {
  const { canMutate } = useAuth();
  const partlySince = summary?.partly_restored_since;
  const blockedSince = summary?.writes_blocked_since;
  const repairRefusal = repairRefusalOf(openRestore);
  const uncertain = partlyRestoredOf(summary) === 'maybe';
  return (
    <>
      {partlySince && (
        <OmError
          placement="load"
          title={`${uncertain ? 'May be only partly' : 'Partly'} restored since ${exactTime(partlySince)}: do not use this cluster`}
          messages={[
            'Backups are refused until a restore succeeds or an admin marks the cluster as repaired.',
            ...(uncertain
              ? [`An abandoned restore may still run. ${RESTART_AGENTS}`]
              : []),
          ]}
          action={
            canMutate && (
              <Stack direction="row" sx={{ gap: 0.5 }}>
                {(!openRestore || isFailedRestore(openRestore)) && (
                  <Button color="inherit" size="small" onClick={onRestore}>
                    Restore a backup
                  </Button>
                )}
                <Tooltip title={repairRefusal}>
                  <Box component="span">
                    <Button
                      color="inherit"
                      size="small"
                      disabled={repairRefusal !== ''}
                      onClick={onMarkRepaired}
                    >
                      Mark as repaired
                    </Button>
                  </Box>
                </Tooltip>
              </Stack>
            )
          }
        />
      )}
      {blockedSince && !isRestoring(openRestore) && (
        <Alert
          severity="warning"
          data-testid="om-writes-blocked-notice"
          action={
            canMutate &&
            open?.kind !== ALLOW_WRITES && (
              <AlertButton severity="warning" onClick={onAllowWrites}>
                Allow writes
              </AlertButton>
            )
          }
        >
          PMM's write block is on since a restore on {exactTime(blockedSince)}:{' '}
          {WRITE_BLOCK_EFFECT}
          {canMutate && (
            <LiftByHand intro="Do it without PMM:" openRestore={openRestore} />
          )}
        </Alert>
      )}
      {summary?.writes_blocked_elsewhere &&
        !blockedSince &&
        !isRestoring(openRestore) && (
          <Alert severity="warning" data-testid="om-writes-blocked-elsewhere">
            {BLOCKED_ELSEWHERE}: {WRITE_BLOCK_EFFECT} PMM does not lift this
            block.
            {canMutate && (
              <LiftByHand
                intro="If nobody blocks writes on purpose, lift it yourself:"
                openRestore={openRestore}
              />
            )}
          </Alert>
        )}
    </>
  );
};
