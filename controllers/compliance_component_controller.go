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

package controllers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/compliance"
	"github.com/l3montree-dev/devguard/database/models"
	_ "github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/shared"
	"github.com/l3montree-dev/devguard/transformer"
	"gorm.io/gorm"

	"github.com/labstack/echo/v4"
)

type ComplianceComponentController struct {
	complianceComponentRepository shared.ComplianceComponentRepository
	compliancePostureRepository   shared.CompliancePostureRepository
	compliancePostureService      shared.CompliancePostureService
	frameworkControlRepository    shared.FrameworkControlRepository
}

func NewComplianceComponentController(complianceComponentRepository shared.ComplianceComponentRepository, compliancePostureRepository shared.CompliancePostureRepository, compliancePostureService shared.CompliancePostureService, frameworkControlRepository shared.FrameworkControlRepository) *ComplianceComponentController {
	return &ComplianceComponentController{
		complianceComponentRepository: complianceComponentRepository,
		compliancePostureRepository:   compliancePostureRepository,
		compliancePostureService:      compliancePostureService,
		frameworkControlRepository:    frameworkControlRepository,
	}
}

// @Summary List the compliance components which apply to the organization
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Success 200 {array} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/compliance-components/ [get]
func (c *ComplianceComponentController) OrgList(ctx shared.Context) error {
	return c.List(ctx)
}

// @Summary List the compliance components which apply to the project
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Success 200 {array} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-components/ [get]
func (c *ComplianceComponentController) ProjectList(ctx shared.Context) error {
	return c.List(ctx)
}

// @Summary List the compliance components which apply to the asset
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Success 200 {array} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/compliance-components/ [get]
func (c *ComplianceComponentController) AssetList(ctx shared.Context) error {
	return c.List(ctx)
}

func (c *ComplianceComponentController) List(ctx shared.Context) error {
	filter := shared.GetFilterQuery(ctx)
	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, _, _ := getOwnershipFromCtx(ctx)

	components, err := c.complianceComponentRepository.ListAll(ctx.Request().Context(), nil, orgID, projectID, assetID, filter)
	if err != nil {
		return err
	}

	result := make([]any, 0, len(components))
	for _, comp := range components {
		result = append(result, transformer.ComplianceComponentToDetailsDTO(comp))
	}

	return ctx.JSON(200, result)
}

// @Summary Get compliance component details
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 200 {object} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/compliance-components/{complianceComponentID}/ [get]
func (c *ComplianceComponentController) OrgDetails(ctx shared.Context) error {
	return c.Details(ctx)
}

// @Summary Get compliance component details
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 200 {object} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-components/{complianceComponentID}/ [get]
func (c *ComplianceComponentController) ProjectDetails(ctx shared.Context) error {
	return c.Details(ctx)
}

// @Summary Get compliance component details
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 200 {object} dtos.ComplianceComponentDetails
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/compliance-components/{complianceComponentID}/ [get]
func (c *ComplianceComponentController) AssetDetails(ctx shared.Context) error {
	return c.Details(ctx)
}

func (c *ComplianceComponentController) Details(ctx shared.Context) error {
	id, err := uuid.Parse(ctx.Param("complianceComponentID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid complianceComponentID")
	}

	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, _, _ := getOwnershipFromCtx(ctx)

	component, err := c.complianceComponentRepository.GetDetails(ctx.Request().Context(), nil, orgID, projectID, assetID, id)
	if err != nil {
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "compliance component not found")
		}
		return err
	}

	return ctx.JSON(200, transformer.ComplianceComponentToDetailsDTO(*component))
}

// @Summary Remove a compliance component from the organization
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 204
// @Router /organizations/{organization}/compliance-components/{complianceComponentID}/ [delete]
func (c *ComplianceComponentController) OrgDelete(ctx shared.Context) error {
	return c.Delete(ctx)
}

// @Summary Remove a compliance component from the project
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 204
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-components/{complianceComponentID}/ [delete]
func (c *ComplianceComponentController) ProjectDelete(ctx shared.Context) error {
	return c.Delete(ctx)
}

// @Summary Remove a compliance component from the asset
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param complianceComponentID path string true "Compliance component ID"
// @Success 204
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/compliance-components/{complianceComponentID}/ [delete]
func (c *ComplianceComponentController) AssetDelete(ctx shared.Context) error {
	return c.Delete(ctx)
}

func (c *ComplianceComponentController) Delete(ctx shared.Context) error {
	id, err := uuid.Parse(ctx.Param("complianceComponentID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid complianceComponentID")
	}

	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, _, _ := getOwnershipFromCtx(ctx)

	deleted, err := c.complianceComponentRepository.DeleteComponent(ctx.Request().Context(), nil, orgID, projectID, assetID, id)
	if err != nil {
		return echo.NewHTTPError(500, "could not delete compliance component").WithInternal(err)
	}
	if !deleted {
		return echo.NewHTTPError(404, "compliance component is not uploaded in this scope")
	}
	return ctx.NoContent(204)
}

type statementPayload struct {
	ImplementationStatus string `json:"implementationStatus"`
	Description          string `json:"description"`
}

// @Summary Create a compliance statement for a component
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param controlHash path string true "Control hash"
// @Param complianceComponentID path string true "Compliance component ID"
// @Param body body statementPayload true "Request body"
// @Success 201 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/compliance-postures/{controlHash}/components/{complianceComponentID}/ [post]
func (c *ComplianceComponentController) OrgCreateStatement(ctx shared.Context) error {
	return c.CreateStatement(ctx)
}

// @Summary Create a compliance statement for a component
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param controlHash path string true "Control hash"
// @Param complianceComponentID path string true "Compliance component ID"
// @Param body body statementPayload true "Request body"
// @Success 201 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-postures/{controlHash}/components/{complianceComponentID} [post]
func (c *ComplianceComponentController) ProjectCreateStatement(ctx shared.Context) error {
	return c.CreateStatement(ctx)
}

// @Summary Create a compliance statement for a component
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param controlHash path string true "Control hash"
// @Param complianceComponentID path string true "Compliance component ID"
// @Param body body statementPayload true "Request body"
// @Success 201 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/compliance-postures/{controlHash}/components/{complianceComponentID} [post]
func (c *ComplianceComponentController) AssetVersionCreateStatement(ctx shared.Context) error {
	return c.CreateStatement(ctx)
}

func (c *ComplianceComponentController) CreateStatement(ctx shared.Context) error {
	controlHash, err := getControlHashFromCtx(ctx)
	if err != nil {
		return err
	}
	complianceComponentID, err := uuid.Parse(ctx.Param("complianceComponentID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid complianceComponentID")
	}

	var payload statementPayload
	if err := json.NewDecoder(ctx.Request().Body).Decode(&payload); err != nil {
		return echo.NewHTTPError(400, "invalid payload").WithInternal(err)
	}

	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, assetVersionID, assetVersionName := getOwnershipFromCtx(ctx)
	userAgent := ctx.Request().UserAgent()

	implemented, err := c.implementedControl(ctx, controlHash, complianceComponentID)
	if err != nil {
		return err
	}

	posture := models.CompliancePosture{
		ControlHash:      controlHash,
		OrgID:            orgID,
		ProjectID:        projectID,
		AssetID:          assetID,
		AssetVersionID:   assetVersionID,
		AssetVersionName: assetVersionName,
	}
	posture.ID = posture.CalculateHash()

	var created *models.ComplianceComponentImplementsControlStatement
	err = c.compliancePostureRepository.Transaction(ctx.Request().Context(), func(tx *gorm.DB) error {
		compliancePosture, err := c.compliancePostureRepository.FindOrCreate(ctx.Request().Context(), tx, posture)
		if err != nil {
			return fmt.Errorf("failed to find or create compliance posture: %w", err)
		}

		statement := models.ComplianceComponentImplementsControlStatement{
			CompliancePostureID:   compliancePosture.ID,
			ComplianceComponentID: complianceComponentID,
			DocumentID:            implemented.DocumentID,
			ControlID:             implemented.ControlID,
			ImplementationStatus:  payload.ImplementationStatus,
			Description:           payload.Description,
		}

		created, err = c.complianceComponentRepository.CreateStatement(ctx.Request().Context(), tx, statement)
		if err != nil {
			return err
		}

		ev := models.NewAttachedComplianceComponentEvent(compliancePosture.ID, shared.GetSession(ctx).GetActorName(), &userAgent)
		return c.compliancePostureRepository.ApplyAndSave(ctx.Request().Context(), tx, compliancePosture, &ev)
	})
	if err != nil {
		return err
	}

	return ctx.JSON(201, transformer.ComplianceComponentImplementsControlStatementToDTO(*created))
}

// Both the control and the component have to apply to the scope.
func (c *ComplianceComponentController) implementedControl(ctx shared.Context, controlHash string, complianceComponentID uuid.UUID) (models.ComplianceComponentImplementsControl, error) {
	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, assetVersionID, _ := getOwnershipFromCtx(ctx)

	posture, err := c.compliancePostureService.GetForControl(ctx.Request().Context(), nil, controlHash, assetVersionID, assetID, projectID, orgID)
	if err != nil {
		if shared.IsNotFound(err) {
			return models.ComplianceComponentImplementsControl{}, echo.NewHTTPError(404, "control not found")
		}
		return models.ComplianceComponentImplementsControl{}, err
	}
	component, err := c.complianceComponentRepository.GetDetails(ctx.Request().Context(), nil, orgID, projectID, assetID, complianceComponentID)
	if err != nil {
		if shared.IsNotFound(err) {
			return models.ComplianceComponentImplementsControl{}, echo.NewHTTPError(404, "compliance component not found")
		}
		return models.ComplianceComponentImplementsControl{}, err
	}

	for _, sf := range posture.FrameworkControl.Frameworks {
		for _, implemented := range component.ImplementedControls {
			if implemented.DocumentID == sf.DocumentID && implemented.ControlID == posture.FrameworkControl.ControlID {
				return implemented, nil
			}
		}
	}
	return models.ComplianceComponentImplementsControl{}, echo.NewHTTPError(400, "the compliance component does not implement this control")
}

// @Summary Update a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param statementID path string true "Statement ID"
// @Param body body statementPayload true "Request body"
// @Success 200 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/compliance-postures/components/{statementID}/ [put]
func (c *ComplianceComponentController) OrgUpdateStatement(ctx shared.Context) error {
	return c.UpdateStatement(ctx)
}

// @Summary Update a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param statementID path string true "Statement ID"
// @Param body body statementPayload true "Request body"
// @Success 200 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-postures/components/{statementID} [put]
func (c *ComplianceComponentController) ProjectUpdateStatement(ctx shared.Context) error {
	return c.UpdateStatement(ctx)
}

// @Summary Update a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param statementID path string true "Statement ID"
// @Param body body statementPayload true "Request body"
// @Success 200 {object} dtos.ComplianceComponentImplementsControlStatement
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/compliance-postures/components/{statementID} [put]
func (c *ComplianceComponentController) AssetVersionUpdateStatement(ctx shared.Context) error {
	return c.UpdateStatement(ctx)
}

func (c *ComplianceComponentController) UpdateStatement(ctx shared.Context) error {
	statementID, err := uuid.Parse(ctx.Param("statementID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid statementID")
	}

	var payload statementPayload
	if err := json.NewDecoder(ctx.Request().Body).Decode(&payload); err != nil {
		return echo.NewHTTPError(400, "invalid payload").WithInternal(err)
	}

	updated, err := c.complianceComponentRepository.UpdateStatement(ctx.Request().Context(), nil, statementID, payload.ImplementationStatus, payload.Description)
	if err != nil {
		return err
	}

	return ctx.JSON(200, transformer.ComplianceComponentImplementsControlStatementToDTO(*updated))
}

// @Summary Delete a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param statementID path string true "Statement ID"
// @Success 200 {object} object
// @Router /organizations/{organization}/compliance-postures/components/{statementID}/ [delete]
func (c *ComplianceComponentController) OrgDeleteStatement(ctx shared.Context) error {
	return c.DeleteStatement(ctx)
}

// @Summary Delete a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param statementID path string true "Statement ID"
// @Success 200 {object} object
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-postures/components/{statementID} [delete]
func (c *ComplianceComponentController) ProjectDeleteStatement(ctx shared.Context) error {
	return c.DeleteStatement(ctx)
}

// @Summary Delete a compliance statement
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param assetVersionSlug path string true "Asset version slug"
// @Param statementID path string true "Statement ID"
// @Success 200 {object} object
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/refs/{assetVersionSlug}/compliance-postures/components/{statementID} [delete]
func (c *ComplianceComponentController) AssetVersionDeleteStatement(ctx shared.Context) error {
	return c.DeleteStatement(ctx)
}

func (c *ComplianceComponentController) DeleteStatement(ctx shared.Context) error {
	statementID, err := uuid.Parse(ctx.Param("statementID"))
	if err != nil {
		return echo.NewHTTPError(400, "invalid statementID")
	}

	userAgent := ctx.Request().UserAgent()

	err = c.compliancePostureRepository.Transaction(ctx.Request().Context(), func(tx *gorm.DB) error {
		deleted, err := c.complianceComponentRepository.DeleteStatement(ctx.Request().Context(), tx, statementID)
		if err != nil {
			return err
		}

		posture, err := c.compliancePostureRepository.Read(ctx.Request().Context(), tx, deleted.CompliancePostureID)
		if err != nil {
			return err
		}

		ev := models.NewRemovedComplianceComponentEvent(deleted.CompliancePostureID, shared.GetSession(ctx).GetActorName(), &userAgent)
		return c.compliancePostureRepository.ApplyAndSave(ctx.Request().Context(), tx, &posture, &ev)
	})
	if err != nil {
		// a missing statementID surfaces as gorm.ErrRecordNotFound from inside the
		// transaction - translate that into a 404 instead of a 500
		if shared.IsNotFound(err) {
			return echo.NewHTTPError(404, "statement not found")
		}
		return err
	}

	return ctx.NoContent(204)
}

// @Summary Upload the components of an OSCAL component definition to the organization
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param body body object true "OSCAL component definition"
// @Success 204
// @Router /organizations/{organization}/compliance-components/ [post]
func (c *ComplianceComponentController) OrgUpload(ctx shared.Context) error {
	return c.Upload(ctx)
}

// @Summary Upload the components of an OSCAL component definition to the project
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param body body object true "OSCAL component definition"
// @Success 204
// @Router /organizations/{organization}/projects/{projectSlug}/compliance-components/ [post]
func (c *ComplianceComponentController) ProjectUpload(ctx shared.Context) error {
	return c.Upload(ctx)
}

// @Summary Upload the components of an OSCAL component definition to the asset
// @Tags Compliance Components
// @Security CookieAuth
// @Security PATAuth
// @Security BearerAuth
// @Param organization path string true "Organization slug"
// @Param projectSlug path string true "Project slug"
// @Param assetSlug path string true "Asset slug"
// @Param body body object true "OSCAL component definition"
// @Success 204
// @Router /organizations/{organization}/projects/{projectSlug}/assets/{assetSlug}/compliance-components/ [post]
func (c *ComplianceComponentController) AssetUpload(ctx shared.Context) error {
	return c.Upload(ctx)
}

func (c *ComplianceComponentController) Upload(ctx shared.Context) error {
	ctx.Request().Body = http.MaxBytesReader(ctx.Response(), ctx.Request().Body, maxOSCALDocumentSize)
	defer ctx.Request().Body.Close()

	data, err := io.ReadAll(ctx.Request().Body)
	if err != nil {
		return echo.NewHTTPError(400, "could not read the component definition").WithInternal(err)
	}

	orgID := shared.GetOrg(ctx).ID
	projectID, assetID, _, _ := getOwnershipFromCtx(ctx)

	// all catalogs of the org are candidates, an org level component also applies to the catalogs of its projects and assets
	catalogs, err := c.frameworkControlRepository.GetOrgFrameworksWithControls(ctx.Request().Context(), nil, orgID)
	if err != nil {
		return echo.NewHTTPError(500, "could not load catalogs").WithInternal(err)
	}

	components, err := compliance.ParseComponentDefinition(data, catalogs)
	if err != nil {
		return echo.NewHTTPError(400, "invalid OSCAL component definition").WithInternal(err)
	}

	if err := c.complianceComponentRepository.SaveComponents(ctx.Request().Context(), nil, orgID, projectID, assetID, components); err != nil {
		return echo.NewHTTPError(500, "could not save the components").WithInternal(err)
	}
	return ctx.NoContent(204)
}
