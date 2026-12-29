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
import { type ReactNode, useState } from 'react';
import Button from '@mui/material/Button';
import ListItemText from '@mui/material/ListItemText';
import ListSubheader from '@mui/material/ListSubheader';
import Menu from '@mui/material/Menu';
import MenuItem from '@mui/material/MenuItem';
import Stack from '@mui/material/Stack';
import Typography from '@mui/material/Typography';
import { useAuth } from '@pmm-extensions/api';
import { NO_BACKUP_POLICY } from '../../../backupPolicies';
import {
  useBackupPoliciesAndScopes,
  useInvalidateSchedules,
} from '../../../backupPolicyHooks';
import { BACKUP_POLICY_KEY } from '../../../backupSettings';
import { OmError } from '../../../components/OmError';
import { inheritedPolicy, isProject, policyLabel } from '../../../policyScopes';
import {
  useDeleteSettingOverride,
  useUpdateSettings,
  writeErrorText,
} from '../../../settingsHooks';
import type { OmSetting } from '../../../types';
import { Messages } from '../../ClusterDetails.messages';

const copy = Messages.backup;

/** Stands in the menu for the cluster following its project's or the global policy. */
const INHERIT = 'inherit';

/** The cluster's policy line, with a menu for an admin to inherit a policy, set one on the cluster, or set none. */
export const ClusterPolicyChoice = ({
  clusterId,
  clusterName,
  policy,
  children,
}: {
  clusterId: string;
  clusterName: string;
  /** The cluster's `backup.policy` as resolved for it, if read. */
  policy: OmSetting | undefined;
  children: ReactNode;
}) => {
  const { canMutate } = useAuth();
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const read = useBackupPoliciesAndScopes();
  const update = useUpdateSettings();
  const revert = useDeleteSettingOverride();
  const invalidate = useInvalidateSchedules();
  if (!canMutate) {
    return <>{children}</>;
  }
  const policies = read.data?.policies ?? [];
  const inherited = inheritedPolicy(clusterId, read.data?.scopes ?? []);
  const own =
    policy?.source === 'OM_SETTING_SOURCE_CLUSTER' &&
    typeof policy.value === 'string'
      ? policy.value
      : undefined;
  const current = own ?? INHERIT;
  const failed = update.error ?? revert.error;
  const choose = (next: string) => {
    setAnchor(null);
    if (next === current) {
      return;
    }
    update.reset();
    revert.reset();
    if (next === INHERIT) {
      revert.mutate(
        { cluster_id: clusterId, key: BACKUP_POLICY_KEY },
        { onSettled: invalidate }
      );
    } else {
      update.mutate(
        { cluster_id: clusterId, values: { [BACKUP_POLICY_KEY]: next } },
        { onSettled: invalidate }
      );
    }
  };
  const item = (value: string, primary: ReactNode, secondary?: ReactNode) => (
    <MenuItem
      key={value}
      selected={value === current}
      onClick={() => choose(value)}
    >
      <ListItemText primary={primary} secondary={secondary} />
    </MenuItem>
  );
  // An own choice that matches what the cluster inherits says how the two differ.
  const stays = (value: string) =>
    !inherited
      ? value === NO_BACKUP_POLICY
        ? copy.staysIfAnySet
        : undefined
      : inherited.policy !== value
        ? undefined
        : isProject(inherited)
          ? copy.staysIfProjectChanges(inherited.name)
          : copy.staysIfGlobalChanges;
  return (
    <Stack sx={{ gap: 0.5 }}>
      <Stack direction="row" sx={{ alignItems: 'center', gap: 1 }}>
        {children}
        <Button
          size="small"
          variant="outlined"
          aria-label={copy.changePolicy(clusterName)}
          aria-haspopup="menu"
          disabled={
            !read.data || !policy || update.isPending || revert.isPending
          }
          onClick={(event) => setAnchor(event.currentTarget)}
        >
          {copy.change}
        </Button>
      </Stack>
      {failed && (
        <OmError
          placement="action"
          title={copy.changeFailed}
          messages={writeErrorText(failed)}
        />
      )}
      <Menu
        anchorEl={anchor}
        open={anchor !== null}
        onClose={() => setAnchor(null)}
      >
        <ListSubheader>{copy.inherit}</ListSubheader>
        {item(
          INHERIT,
          inherited
            ? policyLabel(inherited.policy, policies)
            : copy.noneScheduled,
          !inherited
            ? copy.nothingToInherit
            : isProject(inherited)
              ? copy.inheritedFromProject(inherited.name)
              : copy.inheritedFromGlobal
        )}
        <ListSubheader>{copy.policyHere}</ListSubheader>
        {policies.map((choice) =>
          item(
            choice.policy_id,
            `${choice.name}${choice.enabled ? '' : ' (off)'}`,
            stays(choice.policy_id)
          )
        )}
        {item(NO_BACKUP_POLICY, copy.noneScheduled, stays(NO_BACKUP_POLICY))}
        <Typography
          component="li"
          variant="caption"
          color="text.secondary"
          sx={{ display: 'block', maxWidth: 320, px: 2, py: 1 }}
        >
          {copy.policyFromNow}
        </Typography>
      </Menu>
    </Stack>
  );
};
