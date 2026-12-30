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
import { BACKUP_OWNER_OPERATIONS } from './backups';
import type { OmPbmSummary } from './types';

/** Whether PBM runs on the cluster without PMM having installed it, so PMM offers it nothing. */
export const pbmOutsidePmm = (summary: OmPbmSummary): boolean =>
  summary.state !== 'not_installed' &&
  !summary.installed_by_operations &&
  summary.backup_owner !== BACKUP_OWNER_OPERATIONS;
