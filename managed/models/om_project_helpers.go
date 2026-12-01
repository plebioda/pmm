// Copyright (C) 2023 Percona LLC
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package models

import (
	"errors"
	"fmt"

	"gopkg.in/reform.v1"
)

// DefaultOmProjectID is the always-present Default project seeded by the migration.
const DefaultOmProjectID = "00000000-0000-0000-0000-000000000001"

// FindOmProject returns the project with the given id.
func FindOmProject(q *reform.Querier, id string) (*OmProject, error) {
	project := &OmProject{}
	err := q.SelectOneTo(project, "WHERE id = $1", id)
	if err != nil {
		if errors.Is(err, reform.ErrNoRows) {
			return nil, fmt.Errorf("project '%s' not found", id)
		}
		return nil, err
	}
	return project, nil
}

// FindDefaultOmProject returns the live Default project.
func FindDefaultOmProject(q *reform.Querier) (*OmProject, error) {
	project := &OmProject{}
	err := q.SelectOneTo(project, "WHERE is_default AND removed_at IS NULL")
	if err != nil {
		if errors.Is(err, reform.ErrNoRows) {
			return nil, errors.New("default project not found")
		}
		return nil, err
	}
	return project, nil
}

// ListOmProjects returns all live projects ordered by name.
func ListOmProjects(q *reform.Querier) ([]*OmProject, error) {
	rows, err := q.SelectAllFrom(OmProjectTable, "WHERE removed_at IS NULL ORDER BY name")
	if err != nil {
		return nil, err
	}
	projects := make([]*OmProject, len(rows))
	for i, row := range rows {
		projects[i] = row.(*OmProject) //nolint:forcetypeassert
	}
	return projects, nil
}

// CreateOmProject inserts a new project with the given name.
func CreateOmProject(q *reform.Querier, name string, createdBy *string) (*OmProject, error) {
	project := &OmProject{Name: name, CreatedBy: createdBy}
	err := q.Insert(project)
	if err != nil {
		return nil, err
	}
	return project, nil
}

// RenameOmProject changes a project's name.
func RenameOmProject(q *reform.Querier, id, name string) (*OmProject, error) {
	project, err := FindOmProject(q, id)
	if err != nil {
		return nil, err
	}
	project.Name = name
	err = q.Update(project)
	if err != nil {
		return nil, err
	}
	return project, nil
}

// CountLiveClustersInProject counts the clusters in a project that are not tombstoned; a released
// cluster keeps its project but must not count.
func CountLiveClustersInProject(q *reform.Querier, projectID string) (int, error) {
	var n int
	err := q.QueryRow("SELECT count(*) FROM om_clusters WHERE project_id = $1 AND removed_at IS NULL", projectID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("failed to count clusters in project: %w", err)
	}
	return n, nil
}

// DeleteOmProject tombstones an empty project; it refuses the Default project and one that still
// has a live cluster.
func DeleteOmProject(q *reform.Querier, id string) error {
	project, err := FindOmProject(q, id)
	if err != nil {
		return err
	}
	if project.RemovedAt != nil {
		return nil
	}
	if project.IsDefault {
		return errors.New("the Default project cannot be deleted")
	}
	count, err := CountLiveClustersInProject(q, id)
	if err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("project '%s' still has %d live cluster(s)", id, count)
	}
	now := Now()
	project.RemovedAt = &now
	return q.Update(project)
}

// OmProjectIsLive reports whether a project exists and is not tombstoned.
func OmProjectIsLive(q *reform.Querier, id string) (bool, error) {
	project := &OmProject{}
	err := q.SelectOneTo(project, "WHERE id = $1", id)
	if err != nil {
		if errors.Is(err, reform.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return project.RemovedAt == nil, nil
}
