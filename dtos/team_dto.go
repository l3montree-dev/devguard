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

package dtos

type TeamRequest struct {
	Name           string `json:"name" validate:"required,max=256"`
	Description    string `json:"description" validate:"max=2000"`
	Rules          string `json:"rules" validate:"max=4000"`
	ManagedByRules bool   `json:"managedByRules"`
}

type TeamMemberRequest struct {
	Ids []string `json:"ids" validate:"required,max=100,dive,max=256"`
}

type TeamRoleRequest struct {
	Role string `json:"role" validate:"required,oneof=member admin"`
}

type TeamWithRole struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Role        string `json:"role"`
}
