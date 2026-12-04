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
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { Box, MenuItem, TextField } from '@mui/material';
import { useOmProjects } from './projectHooks';
import type { OmClusterRow, OmServiceInventoryRow } from './types';

/** The sentinel scope that filters nothing. */
export const ALL_PROJECTS = 'all';

const STORAGE_KEY = 'om.project-scope';

interface ProjectScope {
  scope: string;
  setScope: (next: string) => void;
}

// A no-op default so a component rendered without the provider (a unit test) reads
// "all" rather than throwing.
const ProjectScopeContext = createContext<ProjectScope>({
  scope: ALL_PROJECTS,
  setScope: () => {},
});

function readStored(): string {
  try {
    return localStorage.getItem(STORAGE_KEY) || ALL_PROJECTS;
  } catch {
    return ALL_PROJECTS;
  }
}

/**
 * Holds the chosen project scope for every Operations page. It lives in a context rather
 * than the URL because PMM's own sidebar links carry no query string, so a URL param would
 * reset the moment the reader moved between pages. localStorage keeps the choice across a
 * reload and an unmount, which is the behaviour a persistent scope selector needs.
 */
export const ProjectScopeProvider = ({ children }: { children: ReactNode }) => {
  const [scope, setScopeState] = useState<string>(readStored);
  const setScope = useCallback((next: string) => {
    setScopeState(next);
    try {
      localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // A reader with storage blocked still gets scoping for this session.
    }
  }, []);
  const value = useMemo(() => ({ scope, setScope }), [scope, setScope]);
  return (
    <ProjectScopeContext.Provider value={value}>
      {children}
    </ProjectScopeContext.Provider>
  );
};

export const useProjectScope = () => useContext(ProjectScopeContext);

/**
 * The scope selector shown above every Operations page. "All projects" filters nothing;
 * a project narrows the Clusters and Services tabs to that project's managed clusters.
 */
export const ProjectScopePicker = () => {
  const { scope, setScope } = useProjectScope();
  const { data: projects } = useOmProjects();
  const options = projects ?? [];
  // A stored id whose project has since gone reads as "all" rather than hiding everything.
  const known = scope === ALL_PROJECTS || options.some((p) => p.id === scope);
  const value = known ? scope : ALL_PROJECTS;

  return (
    <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 2 }}>
      <TextField
        select
        size="small"
        label="Project scope"
        value={value}
        onChange={(event) => setScope(event.target.value)}
        disabled={options.length === 0}
        sx={{ minWidth: 220 }}
      >
        <MenuItem value={ALL_PROJECTS}>All projects</MenuItem>
        {options.map((project) => (
          <MenuItem key={project.id} value={project.id}>
            {project.name}
          </MenuItem>
        ))}
      </TextField>
    </Box>
  );
};

/** Keep only the services in the chosen project; "all" keeps every row. */
export function servicesInScope(
  rows: OmServiceInventoryRow[],
  scope: string
): OmServiceInventoryRow[] {
  if (scope === ALL_PROJECTS) {
    return rows;
  }
  return rows.filter((row) => row.inventory?.om_project_id === scope);
}

/**
 * Keep only the clusters in the chosen project; "all" keeps every row. A cluster's project
 * is read off its managed services' inventory, so a monitored-only cluster, which has none,
 * never matches a specific project.
 */
export function clustersInScope(
  rows: OmClusterRow[],
  projectByServiceId: Map<string, string>,
  scope: string
): OmClusterRow[] {
  if (scope === ALL_PROJECTS) {
    return rows;
  }
  return rows.filter((row) =>
    row.services.some(
      (service) =>
        service.service_id != null &&
        projectByServiceId.get(service.service_id) === scope
    )
  );
}
