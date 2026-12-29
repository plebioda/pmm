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
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ClusterPolicyChoice } from '../src/cluster-details/components/cluster-backup/ClusterPolicyChoice';
import type { OmSetting, OmSettingSource } from '../src/types';
import { asReadOnlyReader } from './auth';
import {
  CLUSTER,
  aPolicy,
  aScope,
  renderWithClient,
  resetServer,
  server,
  setting,
} from './backupServer';

const hourly = aPolicy({
  policy_id: 'policy-2',
  name: 'hourly',
  enabled: false,
});

/** The global scope, the project shop and its cluster orders, with the policies each sets itself. */
const scopes = (global: string, shop: string, orders: string) => [
  aScope({ policy: global }),
  aScope({ project_id: 'shop', name: 'shop', policy: shop }),
  aScope({
    project_id: 'shop',
    cluster_id: CLUSTER,
    name: 'orders',
    policy: orders,
  }),
];

const policyFrom = (value: string, source: OmSettingSource): OmSetting => ({
  ...setting('backup.policy', value),
  source,
});

beforeEach(() => {
  resetServer();
  server.answers['/backupPolicies'] = {
    policies: [aPolicy(), hourly],
    scopes: scopes('', 'policy-2', 'policy-1'),
  };
});
afterEach(() => vi.unstubAllGlobals());

const show = (policy = policyFrom('policy-1', 'OM_SETTING_SOURCE_CLUSTER')) =>
  renderWithClient(
    <ClusterPolicyChoice
      clusterId={CLUSTER}
      clusterName="orders"
      policy={policy}
    >
      <span>nightly</span>
    </ClusterPolicyChoice>
  );

const openMenu = async () => {
  const change = await screen.findByRole('button', {
    name: 'Change the backup policy of orders',
  });
  await waitFor(() => expect(change).toBeEnabled());
  fireEvent.click(change);
  return screen.findByRole('menu');
};

const choice = (menu: HTMLElement, name: RegExp) =>
  within(menu).getByRole('menuitem', { name });

describe('ClusterPolicyChoice', () => {
  it('offers the inherited policy, every policy and none, marking the choice in force', async () => {
    show();
    const menu = await openMenu();

    expect(
      within(menu)
        .getAllByRole('menuitem')
        .map((item) => item.textContent)
    ).toEqual([
      'hourlyInherited from project shop',
      'nightly',
      'hourly (off)Stays if project shop changes its policy',
      'No scheduled backups',
    ]);
    expect(choice(menu, /^nightly$/)).toHaveClass('Mui-selected');
    expect(menu).toHaveTextContent('A policy counts from now');
  });

  it('removes the cluster own choice to inherit the project policy', async () => {
    show();
    fireEvent.click(choice(await openMenu(), /Inherited from project shop/));

    await waitFor(() =>
      expect(server.writes).toEqual([
        'DELETE /settings/overrides/backup.policy',
      ])
    );
    expect(fetch).toHaveBeenCalledWith(
      expect.stringMatching(
        /\/settings\/overrides\/backup\.policy\?cluster_id=cluster-1$/
      ),
      expect.objectContaining({ method: 'DELETE' })
    );
  });

  it('sets a policy, or none, on the cluster', async () => {
    show(policyFrom('policy-2', 'OM_SETTING_SOURCE_PROJECT'));
    fireEvent.click(choice(await openMenu(), /^nightly$/));
    await waitFor(() => expect(server.writes).toEqual(['PUT /settings']));

    fireEvent.click(choice(await openMenu(), /No scheduled backups/));
    await waitFor(() => expect(server.writes).toHaveLength(2));
    expect(server.bodies).toEqual([
      { cluster_id: CLUSTER, values: { 'backup.policy': 'policy-1' } },
      { cluster_id: CLUSTER, values: { 'backup.policy': 'none' } },
    ]);
  });

  it('writes nothing when the choice in force is picked again', async () => {
    show(policyFrom('policy-2', 'OM_SETTING_SOURCE_PROJECT'));
    const menu = await openMenu();
    expect(choice(menu, /Inherited from project shop/)).toHaveClass(
      'Mui-selected'
    );

    fireEvent.click(choice(menu, /Inherited from project shop/));

    await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
    expect(server.writes).toEqual([]);
  });

  it('names the global policy when the project sets none', async () => {
    server.answers['/backupPolicies'] = {
      policies: [aPolicy(), hourly],
      scopes: scopes('policy-1', '', ''),
    };
    show(policyFrom('policy-1', 'OM_SETTING_SOURCE_GLOBAL'));

    const menu = await openMenu();

    expect(choice(menu, /Inherited from the global setting/)).toHaveTextContent(
      /^nightly/
    );
    expect(choice(menu, /Stays if the global setting/)).toHaveTextContent(
      /^nightly/
    );
  });

  it('offers to inherit when no scope above sets a policy yet', async () => {
    server.answers['/backupPolicies'] = {
      policies: [aPolicy(), hourly],
      scopes: scopes('', '', 'policy-1'),
    };
    show();
    const menu = await openMenu();
    const inherit = choice(menu, /Until the project or the global setting/);

    expect(inherit).toHaveTextContent(/^No scheduled backups/);
    fireEvent.click(inherit);
    await waitFor(() =>
      expect(server.writes).toEqual([
        'DELETE /settings/overrides/backup.policy',
      ])
    );
  });

  it('marks the inherited choice in force when nothing is set anywhere', async () => {
    server.answers['/backupPolicies'] = {
      policies: [aPolicy(), hourly],
      scopes: scopes('', '', ''),
    };
    show(policyFrom('none', 'OM_SETTING_SOURCE_DEFAULT'));
    const menu = await openMenu();

    expect(choice(menu, /Until the project/)).toHaveClass('Mui-selected');
    expect(
      choice(menu, /Stays if the project or the global setting sets a policy/)
    ).toHaveTextContent(/^No scheduled backups/);
  });

  it('says why the policy did not change', async () => {
    server.failing['/settings'] = 'permission denied';
    show();
    fireEvent.click(choice(await openMenu(), /^hourly \(off\)/));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Could not change the policy: permission denied'
    );
  });

  it('shows a reader the policy and no way to change it', () => {
    asReadOnlyReader();
    show();

    expect(screen.getByText('nightly')).toBeVisible();
    expect(screen.queryByRole('button')).toBeNull();
  });
});
