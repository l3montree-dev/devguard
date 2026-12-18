// Copyright (C) 2025 l3montree GmbH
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

type User struct {
	Name      string  `json:"name"`
	ID        string  `json:"id"`
	AvatarURL *string `json:"avatarUrl"`
	Email     string  `json:"-"`

	Role          string `json:"role"`
	Pending       bool   `json:"pending"`
	InheritedRole string `json:"inheritedRole,omitempty"`
}

type MemberType string

const (
	MemberTypeUser       MemberType = "user"
	MemberTypeInvitation MemberType = "invitation"
)

type MemberRef struct {
	ID   string     `json:"id" validate:"required,max=256"`
	Type MemberType `json:"type" validate:"required,oneof=user invitation"`
}
