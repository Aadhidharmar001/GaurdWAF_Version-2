"""
Organization & User Membership Lifecycle Service with Strict Tenant Isolation.
"""

import uuid
from typing import Dict, List, Optional, Tuple

from guardwaf.control_plane.auth.jwt import hash_password, verify_password
from guardwaf.control_plane.models.org import (
    Organization,
    OrganizationMembership,
    OrgStatus,
    Role,
    User,
    UserStatus,
)
from guardwaf.exceptions import GuardWAFConfigurationError, GuardWAFSecurityError


class OrgService:
    def __init__(self):
        self._orgs: Dict[str, Organization] = {}
        self._users: Dict[str, User] = {}
        self._memberships: List[OrganizationMembership] = []

    def create_organization(self, name: str, slug: str) -> Organization:
        org_id = f"org_{uuid.uuid4().hex[:10]}"
        org = Organization(organization_id=org_id, name=name, slug=slug, status=OrgStatus.ACTIVE)
        self._orgs[org_id] = org
        return org

    def create_user(
        self, email: str, display_name: str, password: Optional[str] = None
    ) -> User:
        user_id = f"usr_{uuid.uuid4().hex[:10]}"
        pwd_hash = hash_password(password) if password is not None else None
        user = User(
            user_id=user_id,
            email=email.strip().lower(),
            display_name=display_name,
            status=UserStatus.ACTIVE,
            password_hash=pwd_hash,
        )
        self._users[user_id] = user
        return user

    def get_user_by_email(self, email: str) -> Optional[User]:
        norm = email.strip().lower()
        for u in self._users.values():
            if u.email.strip().lower() == norm:
                return u
        return None

    def set_user_password(self, user_id: str, password: str) -> None:
        user = self._users.get(user_id)
        if not user:
            raise GuardWAFConfigurationError(f"User '{user_id}' not found.")
        user.password_hash = hash_password(password)

    def authenticate_user(
        self, email: str, password: str, organization_id: Optional[str] = None
    ) -> Tuple[User, OrganizationMembership]:
        """Verifies user credentials and active organization membership."""
        if not email or not password:
            raise GuardWAFSecurityError("Email and password are required.", tool_name="cp_auth")

        user = self.get_user_by_email(email)
        if not user or user.status != UserStatus.ACTIVE or not user.password_hash:
            raise GuardWAFSecurityError("Invalid credentials.", tool_name="cp_auth")

        if not verify_password(password, user.password_hash):
            raise GuardWAFSecurityError("Invalid credentials.", tool_name="cp_auth")

        memberships = [m for m in self._memberships if m.user_id == user.user_id]
        if organization_id:
            memberships = [m for m in memberships if m.organization_id == organization_id]
        if not memberships:
            raise GuardWAFSecurityError(
                "User does not hold active membership in the requested organization.",
                tool_name="cp_auth",
            )
        membership = memberships[0]
        org = self._orgs.get(membership.organization_id)
        if not org or org.status != OrgStatus.ACTIVE:
            raise GuardWAFSecurityError("Organization is missing or suspended.", tool_name="cp_auth")
        return user, membership

    def add_member(self, organization_id: str, user_id: str, role: Role) -> OrganizationMembership:
        if organization_id not in self._orgs:
            raise GuardWAFConfigurationError(f"Organization '{organization_id}' not found.")
        if user_id not in self._users:
            raise GuardWAFConfigurationError(f"User '{user_id}' not found.")

        mem = OrganizationMembership(
            membership_id=f"mem_{uuid.uuid4().hex[:10]}",
            organization_id=organization_id,
            user_id=user_id,
            role=role,
        )
        self._memberships.append(mem)
        return mem

    def get_membership(self, organization_id: str, user_id: str) -> Optional[OrganizationMembership]:
        for m in self._memberships:
            if m.organization_id == organization_id and m.user_id == user_id:
                return m
        return None

    def verify_tenant_isolation(self, requesting_org_id: str, target_resource_org_id: str) -> None:
        """
        Server-side tenant isolation check.
        Rejects cross-tenant access attempts.
        """
        if requesting_org_id != target_resource_org_id:
            raise GuardWAFSecurityError(
                f"CROSS-TENANT ACCESS BLOCKED: Tenant '{requesting_org_id}' cannot access resource belonging to tenant '{target_resource_org_id}'.",
                tool_name="tenant_isolation",
            )
