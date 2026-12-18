// Package authz defines organization roles and what each may do. Every
// protected API handler asks Allowed before acting; the web app hides
// controls using the same table, but hiding is never the enforcement.
package authz

import "fmt"

// Role is a member's role in an organization.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleViewer Role = "viewer"
)

var rank = map[Role]int{RoleViewer: 1, RoleMember: 2, RoleAdmin: 3, RoleOwner: 4}

// ParseRole validates a role name.
func ParseRole(s string) (Role, error) {
	r := Role(s)
	if _, ok := rank[r]; !ok {
		return "", fmt.Errorf("invalid role %q: want owner, admin, member or viewer", s)
	}
	return r, nil
}

// AtLeast reports whether r is min or a more powerful role.
func (r Role) AtLeast(min Role) bool { return rank[r] >= rank[min] && rank[r] > 0 }

// Action is something a member may do.
type Action string

const (
	ViewOrg             Action = "org:view"
	UpdateOrg           Action = "org:update"
	DeleteOrg           Action = "org:delete"
	ManageMembers       Action = "members:manage" // invite, change roles below owner, remove
	ManageOwners        Action = "owners:manage"  // grant or remove the owner role
	ManageIntegrations  Action = "github:manage"
	ManageRepositories  Action = "repositories:manage" // enable or disable monitoring
	TriggerScan         Action = "scans:trigger"
	CancelScan          Action = "scans:cancel"
	TriageFindings      Action = "findings:triage" // further limited by the policy's dismiss_min_role
	ManagePolicies      Action = "policies:manage"
	ViewAudit           Action = "audit:view"
	ManageBilling       Action = "billing:manage"
	ManageNotifications Action = "notifications:manage"
)

// minimum is the least powerful role allowed each action.
var minimum = map[Action]Role{
	ViewOrg:             RoleViewer,
	TriggerScan:         RoleMember,
	CancelScan:          RoleMember,
	TriageFindings:      RoleMember,
	ManageRepositories:  RoleAdmin,
	ManageIntegrations:  RoleAdmin,
	ManagePolicies:      RoleAdmin,
	ManageMembers:       RoleAdmin,
	ManageNotifications: RoleAdmin,
	ViewAudit:           RoleAdmin,
	UpdateOrg:           RoleAdmin,
	ManageBilling:       RoleOwner,
	ManageOwners:        RoleOwner,
	DeleteOrg:           RoleOwner,
}

// Allowed reports whether role may perform action. Unknown actions and
// roles are denied.
func Allowed(role Role, action Action) bool {
	min, ok := minimum[action]
	return ok && role.AtLeast(min)
}

// Permissions lists the actions role may perform, for the web app.
func Permissions(role Role) []Action {
	var out []Action
	for _, a := range []Action{ViewOrg, UpdateOrg, DeleteOrg, ManageMembers, ManageOwners, ManageIntegrations,
		ManageRepositories, TriggerScan, CancelScan, TriageFindings, ManagePolicies, ViewAudit, ManageBilling, ManageNotifications} {
		if Allowed(role, a) {
			out = append(out, a)
		}
	}
	return out
}

// CanAssign reports whether actor may give target the role to (or take
// it away). Admins manage admins, members and viewers; only owners grant
// or remove ownership.
func CanAssign(actor, to Role) bool {
	if to == RoleOwner {
		return actor == RoleOwner
	}
	return Allowed(actor, ManageMembers)
}
