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
	"github.com/l3montree-dev/devguard/shared"
	"github.com/labstack/echo/v4"
)

type UserController struct{}

func NewUserController() *UserController {
	return &UserController{}
}

// @Summary Delete the account of the current user
// @Tags Authentication
// @Security CookieAuth
// @Success 204
// @Router /account [delete]
func (controller *UserController) DeleteAccount(ctx shared.Context) error {
	session := shared.GetSession(ctx)
	if session.GetSessionActorType() != shared.SessionActorUser || session.IsAnonymousSession() {
		return echo.NewHTTPError(403, "only users can delete their account")
	}

	err := shared.GetAuthAdminClient(ctx).DeleteIdentity(ctx.Request().Context(), session.GetActorID())
	if err != nil {
		return echo.NewHTTPError(500, "could not delete account").WithInternal(err)
	}
	return ctx.NoContent(204)
}
