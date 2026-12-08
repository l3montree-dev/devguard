package crowdsourcevexing

import (
	"fmt"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/l3montree-dev/devguard/celrules"
	"github.com/l3montree-dev/devguard/database/models"
	"github.com/l3montree-dev/devguard/dtos"
	"github.com/l3montree-dev/devguard/utils"
)

const (
	//minVoterThreshold        = 4
	//todo: we need to adjust the minVoterThreshold to 4 again
	minVoterThreshold        = 1
	minOrganizationAgeInDays = 15
	minTrustscore            = 0.01
	baseDiminishmentFactor   = 0.1
)

type User struct {
	ID string
}

type Organization struct {
	ID         uuid.UUID
	Trustscore float64
	CreatedAt  time.Time
	CreatedBy  string
	UserIDs    []string
}

type Project struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	Trustscore     float64
}

var AssessmentOptions = []dtos.MechanicalJustificationType{dtos.ComponentNotPresent, dtos.VulnerableCodeNotPresent, dtos.VulnerableCodeNotInExecutePath, dtos.VulnerableCodeCannotBeControlledByAdversary, dtos.InlineMitigationsAlreadyExist}

type VoterID struct {
	OrganizationID uuid.UUID
	ProjectID      uuid.UUID
	AssetID        uuid.UUID
	Verified       bool
}

type Vote struct {
	Voters []VoterID
	Value  float64
}

// [Mitigation 8] userVoteTracker tracks how many times each user has voted
// across all paths to apply diminishing returns on repeated votes.
type userVoteTracker struct {
	voteCounts map[string]int // creatorID -> number of votes cast so far
}

func newUserVoteTracker() *userVoteTracker {
	return &userVoteTracker{
		voteCounts: make(map[string]int),
	}
}

// recordVoteAndGetFactor increments the vote count for the organization's
// creator (CreatedBy) and returns the amount for how often the creator
// has already voted in the current voting context
// This is used for diminishing the value of mass-created votes by one user
func (t *userVoteTracker) recordVoteAndGetFactor(organization Organization, diminishmentFactor float64) float64 {
	creator := organization.CreatedBy
	priorVotes := t.voteCounts[creator]
	t.voteCounts[creator]++
	return math.Round(1e12*math.Pow(diminishmentFactor, float64(priorVotes))) / 1e12
}

func getVexRuleFromMatchingRules(vexRuleIdentity string, ruleIDtoIdentityMap map[string]string, matchingRules []models.VEXRule) (models.VEXRule, bool) {
	// inverse the map
	identityToRuleIDMap := make(map[string][]string)
	for ruleID, identity := range ruleIDtoIdentityMap {
		identityToRuleIDMap[identity] = append(identityToRuleIDMap[identity], ruleID)
	}

	// get ALL rules that match the identity
	ruleIDs, exists := identityToRuleIDMap[vexRuleIdentity]
	if !exists {
		return models.VEXRule{}, false
	}

	rulesMap := make(map[string]models.VEXRule)
	for _, rule := range matchingRules {
		rulesMap[rule.ID] = rule
	}

	votedForRules := []models.VEXRule{}
	for _, ruleID := range ruleIDs {
		if rule, exists := rulesMap[ruleID]; exists {
			votedForRules = append(votedForRules, rule)
		}
	}

	if len(votedForRules) == 0 {
		return models.VEXRule{}, false
	}
	// just use the first rules cel expression and assessment from the first rule since they are semantically the same. But aggregate the justification OVER ALL
	aggregatedJustification := ""
	for _, rule := range votedForRules {
		if rule.WasRecommended {
			// do not aggregate the justification of a rule that was already recommended by the crowdsourced vexing algorithm, otherwise we will amplify the justification of a rule that was already recommended and therefore already aggregated
			continue
		}
		if aggregatedJustification != "" {
			aggregatedJustification += "; "
		}
		aggregatedJustification += rule.Justification
	}

	recommendedRule := votedForRules[0]
	recommendedRule.Justification = aggregatedJustification
	return recommendedRule, true
}

// Missing
// [Mitigation  8] Increasingly decrease the value of each vote created by an organization or project of the same user

// Out of scope mitigations:
// [Mitigation  1] Enforce two-factor authentication for DevGuard users
// [Mitigation  2] Implement token expiry
// [Mitigation  3] Enforce system standards for the use of DevGuard
// [Mitigation  4] Provide best-practice guidelines for environment, setup, and security measures
// [Mitigation  5] Implement account recovery
// [Mitigation  6] Implement emergency account lockdown
// [Mitigation  7] Limit the number of organizations and projects a single user can create
// [Mitigation  9] Implement CAPTCHA to prevent automated bot creation
// [Mitigation 12] Require user/organization verification through an external provider
// [Mitigation 14] Enforce multi-factor checks for account disabling
// [Mitigation 16] Implement visual indicators for crucial acceptance actions
// [Mitigation 17] Implement multi-step dialogue for accepting risks and recommendations
// [Mitigation 18] Verify signature if present (might be overkill with TLS)
// [Mitigation 19] Enforce TLS for all requests
// [Mitigations 21-26] Implement rate limiting and load balancing (DoS protection)
// [Mitigation 27] Enforce multi-factor checks for account disabling (token expiration)
// [Mitigation 28] Enforce two-factor authentication for DevGuard users (auth validation)
// [Mitigation 29] Use well-tested authentication framework

// Some more requirements to consider:
// Application / Creation of vex rules counts as a vote

var ErrNoRecommendation = fmt.Errorf("no recommendation")

type Votes struct {
	Verified int `json:"verified"`
	Total    int `json:"total"`
}

// Electorate holds the voters of many votes. Building it once matters: the assets usually come one per rule and a vote
// runs per vuln, rebuilding the lookups every time dominated the crowdsourced vexing daemon.
type Electorate struct {
	assetMap                   map[uuid.UUID]models.Asset
	projectMap                 map[uuid.UUID]Project
	organizationMap            map[uuid.UUID]Organization
	adjustedDiminishmentFactor float64
}

func NewElectorate(organizations []Organization, projects []Project, assets []models.Asset) Electorate {
	electorate := Electorate{
		assetMap:                   make(map[uuid.UUID]models.Asset, len(assets)),
		projectMap:                 make(map[uuid.UUID]Project, len(projects)),
		organizationMap:            make(map[uuid.UUID]Organization, len(organizations)),
		adjustedDiminishmentFactor: baseDiminishmentFactor,
	}
	// If there is only one organization, we don't need a diminishmentfactor and therefore it should be set to 1 (no diminishment, value is worth fully)
	if len(organizations) < 2 {
		electorate.adjustedDiminishmentFactor = 1
	}
	for i := range assets {
		electorate.assetMap[assets[i].ID] = assets[i]
	}
	for _, proj := range projects {
		electorate.projectMap[proj.ID] = proj
	}
	for _, org := range organizations {
		electorate.organizationMap[org.ID] = org
	}
	return electorate
}

func CrowdsourcedVexing(matchingRules []models.VEXRule, organizations []Organization, projects []Project, assets []models.Asset) (models.VEXRule, float64, Votes, error) {
	return NewElectorate(organizations, projects, assets).Vote(matchingRules)
}

func (e Electorate) Vote(matchingRules []models.VEXRule) (models.VEXRule, float64, Votes, error) {
	adjustedDiminishmentFactor := e.adjustedDiminishmentFactor
	assetMap, projectMap, organizationMap := e.assetMap, e.projectMap, e.organizationMap
	var votes = make(map[string]*Vote)
	var validVotesCount = 0

	// [Mitigation 8] Initialize user vote tracker for diminishing returns
	tracker := newUserVoteTracker()

	// Assumptions
	// - The dependency tree is build and passed as parameter
	// - Dependecy Tree if of form e.g.:
	//   {
	//     "ROOT": {Dependecy: "ROOT", Children: ["packageA@1.0.0", "packageB@2.0.0"]}, <- Root node is empty string and has as children all top level dependecies
	//     "packageA@1.0.0": {Dependecy: "packageA@1.0.0", Children: []},
	//     "packageB@2.0.0": {Dependecy: "packageB@2.0.0", Children: []},
	//   }
	// - matchingRules contain every models.VEXRule created by a user (full database list)

	// Since we are dminishing the values of votes with increasing numbers coming from one user it is important to create a consistent behaviour
	// for which vote will have less impact, so we sort the incoming vexrules by when they were last updated (update date implies freshness of rule)
	sort.Slice(matchingRules, func(i, j int) bool {
		return matchingRules[i].CreatedAt.Before(matchingRules[j].CreatedAt)
	})

	ruleIDtoIdentity := make(map[string]string)
	for _, rule := range matchingRules {
		identity, err := celrules.IdentityOfRule(rule)
		if err != nil {
			return models.VEXRule{}, 0, Votes{}, fmt.Errorf("failed to get identity of rule: %w", err)
		}
		ruleIDtoIdentity[rule.ID] = identity
	}
	// Filtering for VexRules that apply to the dependecy tree
	// Deduplucate VexRules based on organizationn and project to avoid replay
	// (every combination of organization and project will be allowed to have one non-contradicting models.VEXRule for a Path submitted)
	for _, rule := range matchingRules {
		identity := ruleIDtoIdentity[rule.ID]
		// For each models.VEXRule, find organization and project id
		asset := assetMap[rule.AssetID]
		if asset.ID == uuid.Nil {
			slog.Error("failed to find asset for VEX rule", "assetID", rule.AssetID)
			continue
		}
		project := projectMap[asset.ProjectID]
		if project.ID == uuid.Nil {
			slog.Error("failed to find project for asset", "projectID", asset.ProjectID)
			continue
		}
		organization := organizationMap[project.OrganizationID]
		if organization.ID == uuid.Nil {
			slog.Error("failed to find organization for project", "organizationID", project.OrganizationID)
			continue
		}

		if organization.Trustscore < 0.0 || organization.Trustscore > 1.0 || project.Trustscore < 0.0 || project.Trustscore > 1.0 {
			slog.Error("trust score malformed", "organizationID", organization.ID, "projectID", project.ID)
			return models.VEXRule{}, 0, Votes{}, fmt.Errorf("trust score malformed for organizationID: %s or projectID: %s", organization.ID, project.ID)
		}

		// [Mitigation 10,11] Minimum organization age check
		if time.Since(organization.CreatedAt) < minOrganizationAgeInDays*24*time.Hour {
			slog.Info("organization does not meet minimum age requirement", "organizationID", organization.ID)
			continue
		}

		// No artifact context is available for a foreign, crowdsourced rule
		// here (it belongs to a different asset entirely), so no leading
		// artifact-identity segment is stripped for this match.

		// [Mitigation 30] Input validation — only choosable options allowed, check if reasoning is within options)
		if utils.Contains(AssessmentOptions, rule.MechanicalJustification) {
			// [Mitigation 20] Replay protection via deduplication of VexRules based on datastructure
			if votes[identity] != nil && votes[identity].Voters != nil {
				alreadyExistingVote := false
				for _, vote := range votes[identity].Voters {
					if vote.OrganizationID == organization.ID && vote.ProjectID == project.ID && vote.AssetID == asset.ID {
						alreadyExistingVote = true
						break
					}
				}
				if !alreadyExistingVote {
					// [Mitigation 8] Apply diminishing returns based on user's prior votes across all paths
					diminishingFactor := tracker.recordVoteAndGetFactor(organization, adjustedDiminishmentFactor)
					// [Mitigation 13] Trustscore is used in calculation of crowdsourced VEX rule
					// Note to mitigation 8: Using an exponential decay approach allows for
					// - lower trusted entities to not be able to surpass high trusted entities with many votes
					// - entities that are trusted on the same level to surpass each other with more votes, but with diminishing returns to prevent abuse
					ruleConfidence := math.Max(math.Max(project.Trustscore, organization.Trustscore), minTrustscore) * diminishingFactor
					votes[identity].Voters = append(votes[identity].Voters, VoterID{
						OrganizationID: organization.ID,
						ProjectID:      project.ID,
						AssetID:        asset.ID,
						Verified:       math.Max(math.Max(project.Trustscore, organization.Trustscore), minTrustscore) >= 1,
					})

					votes[identity].Value += ruleConfidence

					validVotesCount++
				}
			} else {
				// [Mitigation 8] Apply diminishing returns based on user's prior votes across all paths
				diminishingFactor := tracker.recordVoteAndGetFactor(organization, adjustedDiminishmentFactor)
				// [Mitigation 13] Trustscore is used in calculation of crowdsourced VEX rule
				// Note to mitigation 8: Using an exponential decay approach allows for
				// - lower trusted entities to not be able to surpass high trusted entities with many votes
				// - entities that are trusted on the same level to surpass each other with more votes, but with diminishing returns to prevent abuse
				ruleConfidence := math.Max(math.Max(project.Trustscore, organization.Trustscore), minTrustscore) * diminishingFactor
				// This is the case if a vote was cast for a models.VEXRule that hasn't been seen before
				votes[identity] = &Vote{
					Voters: []VoterID{
						{OrganizationID: organization.ID, ProjectID: project.ID, AssetID: asset.ID, Verified: math.Max(math.Max(project.Trustscore, organization.Trustscore), minTrustscore) >= 1},
					},
					Value: 0.0,
				}
				votes[identity].Value += ruleConfidence
				validVotesCount++
			}
		}

	}
	// [Mitigation 15] Require a minimum number of voters for a decision; disabling the recommendation when too few voters remain
	if validVotesCount < minVoterThreshold {
		return models.VEXRule{}, 0, Votes{}, ErrNoRecommendation
	}

	var crowdsourcedVexRule models.VEXRule
	var crowdsourcedVexRuleID string
	var found bool
	var sortableVotes []string
	for key := range votes {
		sortableVotes = append(sortableVotes, key)
	}
	sort.SliceStable(sortableVotes, func(i, j int) bool {
		return votes[sortableVotes[i]].Value < votes[sortableVotes[j]].Value
	})
	// [Mitigation 31] Use standardized cutoff; test with extreme values; define deterministictie-breaking rules
	// After the sorting, the models.VEXRule with the highest confidence will be at the end of the sortableVotes slice, so we can compare it with the second to last to check for a tie
	if len(sortableVotes) == 0 {
		return models.VEXRule{}, 0, Votes{}, ErrNoRecommendation
	}
	if len(sortableVotes) > 1 {
		if votes[sortableVotes[len(sortableVotes)-1]].Value == votes[sortableVotes[len(sortableVotes)-2]].Value {
			// Inconclusive result, no clear winner
			// In this case we don't recommend any models.VEXRule to the user, to encourage manual assessment by the user
			// to generate more data for a better recommendation in the future
			return models.VEXRule{}, 0, Votes{}, ErrNoRecommendation
		} else {
			// At this point we have a recommendation for a models.VEXRule and want to return the datastructure of the models.VEXRule to the user
			// For that take any fitting models.VEXRule from the database, since they should all be the same
			// Concerns here are:
			// 2. Is it privacy wise correct to return any models.VEXRule, considering that the assetID will link the models.VEXRule to an organization?
			// 2. We can strip out the assetID or only return the relevant data to create a new models.VEXRule with the AssetID of the user who needed the recommendation
			crowdsourcedVexRuleID = sortableVotes[len(sortableVotes)-1]

			crowdsourcedVexRule, found = getVexRuleFromMatchingRules(crowdsourcedVexRuleID, ruleIDtoIdentity, matchingRules)
			if !found {
				slog.Error("failed to find crowdsourced VEX rule", "id", crowdsourcedVexRuleID)
				return models.VEXRule{}, 0, Votes{}, fmt.Errorf("failed to find crowdsourced VEX rule for id: %s", crowdsourcedVexRuleID)
			}
			return crowdsourcedVexRule, votes[sortableVotes[len(sortableVotes)-1]].Value, Votes{
				Verified: len(utils.Filter(votes[crowdsourcedVexRuleID].Voters, func(voter VoterID) bool {
					return voter.Verified
				})),
				Total: len(votes[crowdsourcedVexRuleID].Voters),
			}, nil
		}
	} else {
		// Only one models.VEXRule, so we can return it without worrying about ties
		crowdsourcedVexRuleID = sortableVotes[len(sortableVotes)-1]
		crowdsourcedVexRule, found = getVexRuleFromMatchingRules(crowdsourcedVexRuleID, ruleIDtoIdentity, matchingRules)
		if !found {
			slog.Error("failed to find crowdsourced VEX rule", "id", crowdsourcedVexRuleID)
			return models.VEXRule{}, 0, Votes{}, fmt.Errorf("failed to find crowdsourced VEX rule for id: %s", crowdsourcedVexRuleID)
		}
		return crowdsourcedVexRule, votes[sortableVotes[len(sortableVotes)-1]].Value, Votes{
			Verified: len(utils.Filter(votes[crowdsourcedVexRuleID].Voters, func(voter VoterID) bool {
				return voter.Verified
			})),
			Total: len(votes[crowdsourcedVexRuleID].Voters),
		}, nil
	}
}
