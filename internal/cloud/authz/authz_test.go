package authz

import "testing"

func TestPermissions(t *testing.T) {
	cases := []struct {
		role   Role
		action Action
		want   bool
	}{
		{RoleViewer, ViewOrg, true},
		{RoleViewer, TriggerScan, false},
		{RoleViewer, TriageFindings, false},
		{RoleMember, TriggerScan, true},
		{RoleMember, TriageFindings, true},
		{RoleMember, ManageRepositories, false},
		{RoleMember, ManagePolicies, false},
		{RoleAdmin, ManagePolicies, true},
		{RoleAdmin, ManageMembers, true},
		{RoleAdmin, ManageBilling, false},
		{RoleAdmin, DeleteOrg, false},
		{RoleOwner, ManageBilling, true},
		{RoleOwner, DeleteOrg, true},
		{Role("root"), ViewOrg, false},
		{RoleOwner, Action("unknown"), false},
	}
	for _, c := range cases {
		if got := Allowed(c.role, c.action); got != c.want {
			t.Errorf("Allowed(%s, %s) = %v, want %v", c.role, c.action, got, c.want)
		}
	}
}

func TestCanAssign(t *testing.T) {
	if CanAssign(RoleAdmin, RoleOwner) {
		t.Error("admins must not grant ownership")
	}
	if !CanAssign(RoleOwner, RoleOwner) || !CanAssign(RoleAdmin, RoleAdmin) {
		t.Error("expected owners and admins to assign")
	}
	if CanAssign(RoleMember, RoleViewer) {
		t.Error("members must not change roles")
	}
}
