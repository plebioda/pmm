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

package om

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"gopkg.in/reform.v1"

	"github.com/percona/pmm/managed/models"
)

// OperationContributor lets a cross-cutting feature hang work off another kind's lifecycle without
// patching its hooks; a feature embeds NoopContributor and overrides only the phases it needs.
type OperationContributor interface {
	// OnManaged runs in the install-success and import-accept transactions to record owned items and
	// return follow-on children, created queued.
	OnManaged(ctx context.Context, tx *reform.TX, op *models.OmOperation) ([]ChildSpec, error)
	// TeardownSteps runs before a release or uninstall tears anything down, returning steps that run as
	// steps of the parent under its locks.
	TeardownSteps(ctx context.Context, op *models.OmOperation) ([]StepSpec, error)
	// OnReleased runs in the release transaction to register the owned items to keep.
	OnReleased(ctx context.Context, tx *reform.TX, op *models.OmOperation) error
}

// ChildSpec is one follow-on child a contributor asks for, keyed idempotently by parent, feature and
// kind so a re-run of the success transaction adds it at most once.
type ChildSpec struct {
	Feature     string
	Kind        string
	KindVersion int32
	ClusterID   *string
	Params      []byte
}

// StepSpec is one teardown step a contributor contributes to the parent's catalogue.
type StepSpec struct {
	Feature    string
	Phase      string
	Step       string
	TargetKind models.OmStepTargetKind
	TargetID   string
}

// NoopContributor is the embeddable base whose phases do nothing, so a feature implements only what it needs.
type NoopContributor struct{}

// OnManaged does nothing.
func (NoopContributor) OnManaged(context.Context, *reform.TX, *models.OmOperation) ([]ChildSpec, error) {
	return nil, nil
}

// TeardownSteps does nothing.
func (NoopContributor) TeardownSteps(context.Context, *models.OmOperation) ([]StepSpec, error) {
	return nil, nil
}

// OnReleased does nothing.
func (NoopContributor) OnReleased(context.Context, *reform.TX, *models.OmOperation) error {
	return nil
}

// registeredContributor pairs a contributor with its feature name, used to name its warning attention.
type registeredContributor struct {
	feature     string
	contributor OperationContributor
}

// ContributorRegistry is the set of registered cross-feature contributors the Service holds.
type ContributorRegistry struct {
	contributors []registeredContributor
}

// NewContributorRegistry returns an empty registry.
func NewContributorRegistry() *ContributorRegistry {
	return &ContributorRegistry{}
}

// Register adds a contributor under its feature name, rejecting a blank or duplicate feature.
func (r *ContributorRegistry) Register(feature string, c OperationContributor) error {
	if feature == "" {
		return errors.New("contributor registry: feature must not be empty")
	}
	for _, rc := range r.contributors {
		if rc.feature == feature {
			return fmt.Errorf("contributor registry: feature '%s' is already registered", feature)
		}
	}
	r.contributors = append(r.contributors, registeredContributor{feature: feature, contributor: c})
	return nil
}

// childOpNamespace derives the stable id of a follow-on child, so a re-run of the success transaction
// reuses the same child rather than creating a second one.
var childOpNamespace = uuid.NewSHA1(uuid.NameSpaceOID, []byte("om-contributor-child"))

// childOpID is the deterministic id of a parent's follow-on child for a feature and kind.
func childOpID(parentID, feature, kind string) string {
	return uuid.NewSHA1(childOpNamespace, []byte(parentID+":"+feature+":"+kind)).String()
}

// runOnManaged runs each contributor's OnManaged in its own savepoint, so one that fails is rolled back
// and warned about while the parent still commits, and returns the follow-on children the rest asked for.
func runOnManaged(ctx context.Context, tx *reform.TX, reg *ContributorRegistry, op *models.OmOperation) ([]ChildSpec, error) {
	if reg == nil {
		return nil, nil
	}
	var children []ChildSpec
	for i, rc := range reg.contributors {
		var produced []ChildSpec
		runErr := inSavepoint(tx, savepointName(i), func() error {
			var err error
			produced, err = rc.contributor.OnManaged(ctx, tx, op)
			return err
		})
		if runErr != nil {
			err := raiseContributorWarning(tx, op, rc.feature)
			if err != nil {
				return nil, err
			}
			continue
		}
		children = append(children, produced...)
	}
	return children, nil
}

// runOnReleased runs each contributor's OnReleased in its own savepoint, with the same per-contributor
// isolation and warning as OnManaged.
func runOnReleased(ctx context.Context, tx *reform.TX, reg *ContributorRegistry, op *models.OmOperation) error {
	if reg == nil {
		return nil
	}
	for i, rc := range reg.contributors {
		runErr := inSavepoint(tx, savepointName(i), func() error {
			return rc.contributor.OnReleased(ctx, tx, op)
		})
		if runErr == nil {
			continue
		}
		err := raiseContributorWarning(tx, op, rc.feature)
		if err != nil {
			return err
		}
	}
	return nil
}

// teardownSteps collects every contributor's teardown steps; unlike the in-transaction phases these are
// not isolated, so a failure to plan them fails the release or uninstall at that point.
func teardownSteps(ctx context.Context, reg *ContributorRegistry, op *models.OmOperation) ([]StepSpec, error) {
	if reg == nil {
		return nil, nil
	}
	var steps []StepSpec
	for _, rc := range reg.contributors {
		produced, err := rc.contributor.TeardownSteps(ctx, op)
		if err != nil {
			return nil, fmt.Errorf("contributor '%s' teardown steps: %w", rc.feature, err)
		}
		steps = append(steps, produced...)
	}
	return steps, nil
}

// enqueueChildren inserts a contributor's follow-on children as queued child operations, idempotent on
// the deterministic child id so a recovered success transaction does not duplicate them.
func enqueueChildren(tx *reform.TX, parent *models.OmOperation, specs []ChildSpec) error {
	for _, spec := range specs {
		principal, err := json.Marshal(map[string]string{"kind": "follow_on", "feature": spec.Feature})
		if err != nil {
			return fmt.Errorf("failed to marshal child principal: %w", err)
		}
		clusterID := spec.ClusterID
		if clusterID == nil {
			clusterID = parent.ClusterID
		}
		params := spec.Params
		if len(params) == 0 {
			params = []byte("{}")
		}
		kindVersion := spec.KindVersion
		if kindVersion == 0 {
			kindVersion = 1
		}
		_, err = tx.Exec(
			"INSERT INTO om_operations "+
				"(id, kind, kind_version, cluster_id, parent_operation_id, status, version, params_revision, trigger, principal, params, error_fields, created_at) "+
				"VALUES ($1, $2, $3, $4, $5, 'queued', 1, 1, 'policy', $6, $7, '{}', now()) ON CONFLICT (id) DO NOTHING",
			childOpID(parent.ID, spec.Feature, spec.Kind), spec.Kind, kindVersion, clusterID, parent.ID, principal, params)
		if err != nil {
			return fmt.Errorf("failed to enqueue follow-on child: %w", err)
		}
	}
	return nil
}

// raiseContributorWarning raises a warning attention naming a failed contributor, carrying no error
// detail that might leak a secret; it is a no-op for a cluster-less operation that has no subject.
func raiseContributorWarning(tx *reform.TX, op *models.OmOperation, feature string) error {
	if op.ClusterID == nil {
		return nil
	}
	detail, err := json.Marshal(map[string]string{"feature": feature, "operation_id": op.ID})
	if err != nil {
		return err
	}
	var raised bool
	return tx.QueryRow(
		"SELECT om_attention_upsert($1::uuid, $2, 'cluster', $1::uuid, $3, $4::jsonb, '{}'::jsonb, now())",
		*op.ClusterID, AttentionContributorFailed, feature, detail).Scan(&raised)
}

// savepointName is the fixed, injection-free savepoint identifier for the nth contributor.
func savepointName(i int) string {
	return fmt.Sprintf("om_contributor_%d", i)
}

// inSavepoint runs fn inside a savepoint, rolling back to it and returning fn's error on failure so the
// enclosing transaction can continue; one failed statement would otherwise abort the whole transaction.
func inSavepoint(tx *reform.TX, name string, fn func() error) error {
	_, err := tx.Exec("SAVEPOINT " + name)
	if err != nil {
		return fmt.Errorf("failed to open savepoint: %w", err)
	}
	fnErr := fn()
	if fnErr != nil {
		_, err = tx.Exec("ROLLBACK TO SAVEPOINT " + name)
		if err != nil {
			return fmt.Errorf("failed to roll back to savepoint: %w", err)
		}
		return fnErr
	}
	_, err = tx.Exec("RELEASE SAVEPOINT " + name)
	if err != nil {
		return fmt.Errorf("failed to release savepoint: %w", err)
	}
	return nil
}

// contributorSuccess runs the success-transaction contributor phases a kind opts into: OnManaged with its
// follow-on children, then OnReleased, each already isolated per contributor.
func contributorSuccess(ctx context.Context, tx *reform.TX, kind OperationKind, op *models.OmOperation) error {
	if kind.contributors == nil {
		return nil
	}
	if kind.ContributesManaged {
		children, err := runOnManaged(ctx, tx, kind.contributors, op)
		if err != nil {
			return err
		}
		err = enqueueChildren(tx, op, children)
		if err != nil {
			return err
		}
	}
	if kind.ContributesReleased {
		err := runOnReleased(ctx, tx, kind.contributors, op)
		if err != nil {
			return err
		}
	}
	return nil
}

// effectiveSteps returns a kind's own steps with any contributor teardown steps prepended, so teardown
// runs under the parent's locks before the kind removes anything.
func effectiveSteps(ctx context.Context, kind OperationKind, op *models.OmOperation) ([]StepPlan, error) {
	own := kind.Steps(op)
	if !kind.ContributesTeardown || kind.contributors == nil {
		return own, nil
	}
	specs, err := teardownSteps(ctx, kind.contributors, op)
	if err != nil {
		return nil, err
	}
	plans := make([]StepPlan, 0, len(specs)+len(own))
	for _, spec := range specs {
		plans = append(plans, StepPlan{Phase: spec.Phase, Step: spec.Step, TargetKind: spec.TargetKind, TargetID: spec.TargetID})
	}
	return append(plans, own...), nil
}
