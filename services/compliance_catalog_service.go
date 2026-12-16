// Copyright (C) 2026 l3montree GmbH
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package services

import (
	"context"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/compliance"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
)

type complianceCatalogService struct {
	frameworkControlRepository shared.FrameworkControlRepository
}

func NewComplianceCatalogService(frameworkControlRepository shared.FrameworkControlRepository) *complianceCatalogService {
	return &complianceCatalogService{
		frameworkControlRepository: frameworkControlRepository,
	}
}

func (s *complianceCatalogService) SaveCatalog(ctx context.Context, tx shared.DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string, data []byte) error {
	catalog, err := compliance.ParseCatalog(data)
	if err != nil {
		return echo.NewHTTPError(400, "invalid OSCAL catalog").WithInternal(err)
	}
	if len(catalog.Controls) == 0 {
		return echo.NewHTTPError(400, "the catalog contains no controls")
	}

	if name == "" {
		name = catalog.Title
	}
	if name == "" {
		return echo.NewHTTPError(400, "the catalog has no title, please provide a name")
	}

	framework := models.Framework{
		Framework:  name,
		DocumentID: catalog.DocumentID,
		OrgID:      orgID,
		ProjectID:  projectID,
		AssetID:    assetID,
		Controls:   catalog.Controls,
	}
	if err := s.frameworkControlRepository.SaveFramework(ctx, tx, &framework); err != nil {
		return echo.NewHTTPError(500, "could not save catalog").WithInternal(err)
	}
	return nil
}

func (s *complianceCatalogService) DeleteCatalog(ctx context.Context, tx shared.DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID, name string) error {
	deleted, err := s.frameworkControlRepository.DeleteFramework(ctx, tx, orgID, projectID, assetID, name)
	if err != nil {
		return echo.NewHTTPError(500, "could not delete catalog").WithInternal(err)
	}
	if !deleted {
		return echo.NewHTTPError(404, "catalog is not activated in this scope")
	}
	return nil
}

func (s *complianceCatalogService) ListCatalogs(ctx context.Context, tx shared.DB, orgID uuid.UUID, projectID *uuid.UUID, assetID *uuid.UUID) ([]dtos.Framework, error) {
	frameworks, err := s.frameworkControlRepository.GetEffectiveFrameworks(ctx, tx, orgID, projectID, assetID)
	if err != nil {
		return nil, echo.NewHTTPError(500, "could not list catalogs").WithInternal(err)
	}

	catalogs := make([]dtos.Framework, 0, len(frameworks))
	for _, sf := range frameworks {
		catalogs = append(catalogs, dtos.Framework{
			Framework:  sf.Framework,
			DocumentID: sf.DocumentID,
			ProjectID:  sf.ProjectID,
			AssetID:    sf.AssetID,
		})
	}
	return catalogs, nil
}
