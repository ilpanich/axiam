import { createBrowserRouter, Navigate } from "react-router";
import { ProtectedRoute } from "@/components/ProtectedRoute";
import { AppLayout } from "@/components/layout/AppLayout";
import { LoginPage } from "@/pages/LoginPage";
import { BootstrapPage } from "@/pages/BootstrapPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { OrganizationsPage } from "@/pages/organizations/OrganizationsPage";
import { OrganizationDetailPage } from "@/pages/organizations/OrganizationDetailPage";
import { TenantDetailPage } from "@/pages/organizations/TenantDetailPage";
import { UsersPage } from "@/pages/users/UsersPage";
import { UserDetailPage } from "@/pages/users/UserDetailPage";
import { GroupsPage } from "@/pages/groups/GroupsPage";
import { GroupDetailPage } from "@/pages/groups/GroupDetailPage";
import { RolesPage } from "@/pages/roles/RolesPage";
import { RoleDetailPage } from "@/pages/roles/RoleDetailPage";
import { PermissionsPage } from "@/pages/permissions/PermissionsPage";
import { ResourcesPage } from "@/pages/resources/ResourcesPage";
import { CertificatesPage } from "@/pages/certificates/CertificatesPage";
import { WebhooksPage } from "@/pages/webhooks/WebhooksPage";
import { ReactorsPage } from "@/pages/reactors/ReactorsPage";
import { PgpKeysPage } from "@/pages/pgp/PgpKeysPage";
import { AuditLogsPage } from "@/pages/audit/AuditLogsPage";
import { OAuth2ClientsPage } from "@/pages/oauth2/OAuth2ClientsPage";
import { NotificationRulesPage } from "@/pages/notifications/NotificationRulesPage";
import { ServiceAccountsPage } from "@/pages/service-accounts/ServiceAccountsPage";
import { ScimTokensPage } from "@/pages/scim/ScimTokensPage";
import { FederationPage } from "@/pages/federation/FederationPage";
import { TenantsPage } from "@/pages/tenants/TenantsPage";
import { SettingsPage } from "@/pages/settings/SettingsPage";
import { AttestationPolicyPage } from "@/pages/settings/AttestationPolicyPage";
import { DirectoryPage } from "@/pages/directory/DirectoryPage";
import { SamlPage } from "@/pages/saml/SamlPage";
import { NetworkAccessPage } from "@/pages/network/NetworkAccessPage";
import { ScimTargetsPage } from "@/pages/scim-targets/ScimTargetsPage";
import { SsfStreamsPage } from "@/pages/ssf/SsfStreamsPage";
import { AccountLockReportsPage } from "@/pages/account-lock-reports/AccountLockReportsPage";
import { ProfilePage } from "@/pages/profile/ProfilePage";
import { ChangePasswordPage } from "@/pages/profile/ChangePasswordPage";
import { MfaManagementPage } from "@/pages/profile/MfaManagementPage";
import { ForgotPasswordPage } from "@/pages/auth/ForgotPasswordPage";
import { ResetPasswordPage } from "@/pages/auth/ResetPasswordPage";
import { VerifyEmailPage } from "@/pages/auth/VerifyEmailPage";
import { EmailChangeReportPage } from "@/pages/auth/EmailChangeReportPage";
import { MfaSetupPage } from "@/pages/auth/MfaSetupPage";
import { SsoCallbackPage } from "@/pages/auth/SsoCallbackPage";
import { LinkProviderInvitationPage } from "@/pages/auth/LinkProviderInvitationPage";
import { DevicePage } from "@/pages/device/DevicePage";
import { CibaApprovalPage } from "@/pages/ciba/CibaApprovalPage";
import { ConsentPage } from "@/pages/ConsentPage";
import { consentCrumb } from "@/lib/consentRequest";
import { PrivacyPage } from "@/pages/privacy/PrivacyPage";

export const router = createBrowserRouter([
  // Public routes (no AppLayout, no auth required)
  {
    path: "/login",
    element: <LoginPage />,
  },
  {
    path: "/bootstrap",
    element: <BootstrapPage />,
  },
  {
    path: "/auth/forgot-password",
    element: <ForgotPasswordPage />,
  },
  {
    path: "/auth/reset-password",
    element: <ResetPasswordPage />,
  },
  {
    path: "/auth/verify-email",
    element: <VerifyEmailPage />,
  },
  {
    // O-7: the "this wasn't me" link of an email-change notice. Public: its
    // visitor is the owner of the previous address, who may have no session.
    // Rendering the page sends nothing; only its button does.
    path: "/auth/email-change-report",
    element: <EmailChangeReportPage />,
  },
  {
    // Where every identity provider returns the browser. Public by necessity:
    // the whole point of the route is that the visitor has no session yet.
    path: "/auth/sso/callback",
    element: <SsoCallbackPage />,
  },
  {
    // The same page at the URL each provider has for itself (T-65).
    path: "/auth/sso/callback/:configId",
    element: <SsoCallbackPage />,
  },
  {
    // U-2b: the landing page of an administrator's "link a sign-in provider"
    // mail. Public, because the person may not be signed in yet; it only keeps
    // the invitation for this tab and points them at their profile.
    path: "/link-provider",
    element: <LinkProviderInvitationPage />,
  },
  {
    path: "/auth/mfa-setup",
    element: <MfaSetupPage />,
  },

  // Protected routes under AppLayout
  {
    path: "/",
    element: <AppLayout />,
    children: [
      {
        index: true,
        element: <Navigate to="/dashboard" replace />,
      },
      {
        path: "dashboard",
        element: <DashboardPage />,
        handle: { crumb: "Dashboard" },
      },
      {
        element: <ProtectedRoute permission="organizations:list" />,
        children: [
          {
            path: "organizations",
            element: <OrganizationsPage />,
            handle: { crumb: "Organizations" },
          },
          {
            path: "organizations/:orgId",
            element: <OrganizationDetailPage />,
            handle: { crumb: "Organization Details" },
          },
          {
            // Also refused (ForbiddenPage, no fetch) by the page itself unless
            // `organizationPrincipalReaches(user, tenantId)` — the server's
            // tenant read requires an organization principal whose reach
            // covers that tenant (SA-02, reviews QR8-1 and QR9-2).
            path: "organizations/:orgId/tenants/:tenantId",
            element: <TenantDetailPage />,
            handle: { crumb: "Tenant Details" },
          },
        ],
      },
      {
        // CQ-F30: tenants gets its own permission (matches Sidebar's
        // "tenants:list" gate) rather than piggybacking on organizations.
        element: <ProtectedRoute permission="tenants:list" />,
        children: [
          {
            path: "tenants",
            element: <TenantsPage />,
            handle: { crumb: "Tenants" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="users:list" />,
        children: [
          {
            path: "users",
            element: <UsersPage />,
            handle: { crumb: "Users" },
          },
          {
            path: "users/:userId",
            element: <UserDetailPage />,
            handle: { crumb: "User Details" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="groups:list" />,
        children: [
          {
            path: "groups",
            element: <GroupsPage />,
            handle: { crumb: "Groups" },
          },
          {
            path: "groups/:groupId",
            element: <GroupDetailPage />,
            handle: { crumb: "Group Details" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="roles:list" />,
        children: [
          {
            path: "roles",
            element: <RolesPage />,
            handle: { crumb: "Roles" },
          },
          {
            path: "roles/:roleId",
            element: <RoleDetailPage />,
            handle: { crumb: "Role Details" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="permissions:list" />,
        children: [
          {
            path: "permissions",
            element: <PermissionsPage />,
            handle: { crumb: "Permissions" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="resources:list" />,
        children: [
          {
            path: "resources",
            element: <ResourcesPage />,
            handle: { crumb: "Resources" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="certificates:list" />,
        children: [
          {
            path: "certificates",
            element: <CertificatesPage />,
            handle: { crumb: "Certificates" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="webhooks:list" />,
        children: [
          {
            path: "webhooks",
            element: <WebhooksPage />,
            handle: { crumb: "Webhooks" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="reactors:list" />,
        children: [
          {
            path: "reactors",
            element: <ReactorsPage />,
            handle: { crumb: "Reactors" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="pgp_keys:list" />,
        children: [
          {
            path: "pgp-keys",
            element: <PgpKeysPage />,
            handle: { crumb: "PGP Keys" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="oauth2_clients:list" />,
        children: [
          {
            path: "oauth2-clients",
            element: <OAuth2ClientsPage />,
            handle: { crumb: "OAuth2 Clients" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="audit_logs:list" />,
        children: [
          {
            path: "audit-logs",
            element: <AuditLogsPage />,
            handle: { crumb: "Audit Logs" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="notification_rules:list" />,
        children: [
          {
            path: "notification-rules",
            element: <NotificationRulesPage />,
            handle: { crumb: "Notification Rules" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="service_accounts:list" />,
        children: [
          {
            path: "service-accounts",
            element: <ServiceAccountsPage />,
            handle: { crumb: "Service Accounts" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="scim_tokens:list" />,
        children: [
          {
            path: "scim-tokens",
            element: <ScimTokensPage />,
            handle: { crumb: "SCIM Provisioning" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="federation:list" />,
        children: [
          {
            path: "federation",
            element: <FederationPage />,
            handle: { crumb: "Federation" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="settings:get" />,
        children: [
          {
            path: "settings",
            element: <SettingsPage />,
            handle: { crumb: "Settings" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="directory:read" />,
        children: [
          {
            path: "directory",
            element: <DirectoryPage />,
            handle: { crumb: "Directory" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="saml_sp:read" />,
        children: [
          {
            path: "saml",
            element: <SamlPage />,
            handle: { crumb: "SAML Service Providers" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="scim_targets:read" />,
        children: [
          {
            path: "scim-targets",
            element: <ScimTargetsPage />,
            handle: { crumb: "SCIM Targets" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="network:read" />,
        children: [
          {
            path: "network",
            element: <NetworkAccessPage />,
            handle: { crumb: "Network access" },
          },
        ],
      },
      {
        // O-7: reports filed through an email-change notice, and the unlock.
        element: <ProtectedRoute permission="users:review_lock_reports" />,
        children: [
          {
            path: "account-lock-reports",
            element: <AccountLockReportsPage />,
            handle: { crumb: "Account-lock reports" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="ssf_streams:read" />,
        children: [
          {
            path: "ssf",
            element: <SsfStreamsPage />,
            handle: { crumb: "SSF Streams" },
          },
        ],
      },
      {
        element: <ProtectedRoute permission="webauthn_policy:read" />,
        children: [
          {
            path: "settings/webauthn-attestation-policy",
            element: <AttestationPolicyPage />,
            handle: { crumb: "WebAuthn Attestation Policy" },
          },
        ],
      },
      {
        path: "profile",
        element: <ProfilePage />,
        handle: { crumb: "Profile" },
      },
      {
        path: "profile/change-password",
        element: <ChangePasswordPage />,
        handle: { crumb: "Change Password" },
      },
      {
        path: "profile/mfa",
        element: <MfaManagementPage />,
        handle: { crumb: "MFA Methods" },
      },
      {
        // B2/R4.1: no permission gate -- approving one's own device grant
        // needs only an authenticated session, the same "requiredPermission:
        // null" class as /profile (see Sidebar.tsx). AppLayout's own guard
        // above still redirects unauthenticated visitors to /login.
        path: "device",
        element: <DevicePage />,
        handle: { crumb: "Connect a Device" },
      },
      {
        // G-7 / T23.7.2 -- the user's half of a CIBA request, reached from the
        // link in the notification mail. No permission gate: deciding a request
        // addressed to oneself needs only an authenticated session, the same
        // self-service class as /device. A visitor who is not signed in is sent
        // to /login by AppLayout and brought back here (the `return_to` it
        // builds is validated by `sanitizeReturnTo`).
        path: "ciba/approve",
        element: <CibaApprovalPage />,
        handle: { crumb: "Approve a sign-in" },
      },
      {
        // W7 / X7 G8 -- the OpenID Connect consent screen. Inside AppLayout
        // because it is only ever reached by a signed-in browser: the
        // authorization endpoint resolves the principal before it can decide
        // that consent is what is missing, so an anonymous visitor here has
        // arrived by hand and AppLayout's guard sends them to /login, which is
        // the right answer.
        //
        // No permission gate: consenting to release one's own details is the
        // same self-service class as /privacy and /device.
        path: "consent",
        element: <ConsentPage />,
        handle: { crumb: consentCrumb },
      },
      {
        // GDPR Art. 15/17 self-service export & erasure -- every
        // authenticated user manages their own data here; the optional
        // "act on behalf of" fields are gated inline on gdpr:export /
        // users:erase (see PrivacyPage.tsx), matching the null-permission
        // self-service class rather than a route-level ProtectedRoute.
        path: "privacy",
        element: <PrivacyPage />,
        handle: { crumb: "Privacy & Data" },
      },
    ],
  },

  // Catch-all
  {
    path: "*",
    element: <Navigate to="/dashboard" replace />,
  },
]);
