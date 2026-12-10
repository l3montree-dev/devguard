// Copyright (C) 2023 Tim Bastin, l3montree GmbH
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
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package shared

import "context"

type SessionActor string

const (
	SessionActorUser    SessionActor = "user"
	SessionActorOrg     SessionActor = "org"
	SessionActorProject SessionActor = "project"
	SessionActorAsset   SessionActor = "asset"
)

type AuthSession interface {
	GetActorID() string
	GetScopes() []string
	IsInstanceAdmin() bool
	GetSessionActorType() SessionActor
	// GetActorName returns a human-readable, type-disambiguated identifier for
	// audit trails / actor stamps
	GetActorName() string
	IsAnonymousSession() bool
}

type session struct {
	ownerID          string
	tokenDescription string
	scopes           []string
	isInstanceAdmin  bool
	ownerType        SessionActor
}

func (a session) IsInstanceAdmin() bool {
	return a.isInstanceAdmin
}

func (a session) GetActorID() string {
	return a.ownerID
}

func (a session) GetSessionActorType() SessionActor {
	return a.ownerType
}

func (a session) GetScopes() []string {
	return a.scopes
}

func (a session) GetActorName() string {
	if a.ownerType != SessionActorUser && a.tokenDescription != "" {
		return a.tokenDescription
	}
	switch a.ownerType {
	case SessionActorUser:
		return a.ownerID
	case SessionActorOrg:
		return "Organization Access Token"
	case SessionActorProject:
		return "Project Access Token"
	case SessionActorAsset:
		return "Asset Access Token"
	default:
		return "Unknown Actor"
	}
}

func (a session) IsAnonymousSession() bool {
	return a.ownerID == NoSessionID
}

func NewSession(ownerID string, ownerType SessionActor, scopes []string, isInstanceAdmin bool) session {
	return session{
		ownerID:         ownerID,
		ownerType:       ownerType,
		scopes:          scopes,
		isInstanceAdmin: isInstanceAdmin,
	}
}

func NewPATSession(ownerID, tokenDescription string, ownerType SessionActor, scopes []string) session {
	s := NewSession(ownerID, ownerType, scopes, false)
	s.tokenDescription = tokenDescription
	return s
}

const NoSessionID = "NO_SESSION"

var AnonymousSession session = session{
	ownerID:   NoSessionID,
	ownerType: SessionActorUser,
	scopes:    []string{},
}

type verifiedSessionKey struct{}

func WithVerifiedSession(ctx context.Context, session AuthSession) context.Context {
	return context.WithValue(ctx, verifiedSessionKey{}, session)
}

func VerifiedSessionFrom(ctx context.Context) (AuthSession, bool) {
	session, ok := ctx.Value(verifiedSessionKey{}).(AuthSession)
	return session, ok
}
