import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import {
  OrgEmailTemplatesPanel,
  TenantEmailTemplatesPanel,
} from "./EmailTemplatesPanel";
import { parseTemplateErrors } from "@/services/emailTemplates";
import { renderWithProviders } from "@/test/renderWithProviders";
import { useAuthStore, type AuthUser } from "@/stores/auth";

const admin: AuthUser = {
  id: "u1",
  username: "admin",
  email: "admin@example.com",
  permissions: ["email_config:read", "email_config:write"],
  tenant_id: "t1",
};

const HEADER = { headers: { "X-Axiam-Tenant": "t-url" } };

function template(source: string, html: string) {
  return {
    kind: "password_reset",
    source,
    subject: "Reset",
    html_body: html,
    text_body: "{{action_url}}",
    placeholders: ["username", "action_url"],
    required_placeholders: ["action_url"],
  };
}

const HOSTILE =
  '<img src="https://evil.test/x" onerror="alert(1)"><script>alert(2)</script>';

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({
    user: admin,
    isAuthenticated: true,
    isInitializing: false,
  });
});

async function openEditor() {
  await userEvent.click(
    await screen.findByRole("button", { name: "Edit Password reset" })
  );
}

describe("EmailTemplatesPanel", () => {
  it("lists each kind with its source and shows markup only as text", async () => {
    apiMock.get.mockResolvedValue(res([template("builtin", HOSTILE)]));
    const { container } = renderWithProviders(
      <OrgEmailTemplatesPanel orgId="o1" />
    );
    expect(await screen.findByText("Built-in")).toBeInTheDocument();
    await openEditor();

    expect(screen.getByLabelText("HTML body")).toHaveValue(HOSTILE);
    expect(container.querySelector("img, script, iframe")).toBeNull();
    expect(screen.getByText(/Required in both bodies/)).toBeInTheDocument();
    // Nothing of its own to reset at this level.
    expect(
      screen.queryByRole("button", { name: "Reset to inherited" })
    ).not.toBeInTheDocument();
  });

  it("saves the three texts and puts the server's refusals at their fields", async () => {
    apiMock.get.mockResolvedValue(res([template("builtin", "<p>x</p>")]));
    apiMock.put.mockRejectedValue({
      response: {
        status: 400,
        data: {
          error: "validation_error",
          message:
            "Validation error: Invalid email template: html_body: must contain a link; " +
            "text_body: uses a placeholder this mail is not given; it may use {{username}}",
        },
      },
    });
    renderWithProviders(<OrgEmailTemplatesPanel orgId="o1" />);
    await openEditor();
    await userEvent.click(screen.getByRole("button", { name: "Save template" }));

    await waitFor(() =>
      expect(apiMock.put).toHaveBeenCalledWith(
        "/api/v1/organizations/o1/email-templates/password_reset",
        {
          subject: "Reset",
          html_body: "<p>x</p>",
          text_body: "{{action_url}}",
        },
        undefined
      )
    );
    expect(await screen.findByLabelText("HTML body")).toHaveAccessibleDescription(
      "must contain a link"
    );
    expect(screen.getByLabelText("Text body")).toHaveAccessibleDescription(
      /it may use \{\{username\}\}/
    );
    expect(screen.getByLabelText("Subject")).not.toHaveAttribute("aria-invalid");
  });

  it("resets to the inherited text, acting as the URL tenant", async () => {
    apiMock.get.mockImplementation((url: string) =>
      Promise.resolve(
        res(
          url.endsWith("/password_reset")
            ? template("organization", "<p>inherited</p>")
            : [template("tenant", "<p>own</p>")]
        )
      )
    );
    apiMock.delete.mockResolvedValue(res({}));
    renderWithProviders(<TenantEmailTemplatesPanel tenantId="t-url" />);
    await openEditor();
    await userEvent.click(
      screen.getByRole("button", { name: "Reset to inherited" })
    );
    await userEvent.click(await screen.findByRole("button", { name: "Reset" }));

    await waitFor(() =>
      expect(screen.getByLabelText("HTML body")).toHaveValue("<p>inherited</p>")
    );
    expect(apiMock.delete).toHaveBeenCalledWith(
      "/api/v1/tenants/t-url/email-templates/password_reset",
      HEADER
    );
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/tenants/t-url/email-templates",
      HEADER
    );
  });

  it("is read-only without email_config:write", async () => {
    useAuthStore.setState({
      user: { ...admin, permissions: ["email_config:read"] },
    });
    apiMock.get.mockResolvedValue(res([template("organization", "<p>x</p>")]));
    renderWithProviders(<OrgEmailTemplatesPanel orgId="o1" />);
    await openEditor();
    expect(screen.getByLabelText("Subject")).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Save template" })
    ).not.toBeInTheDocument();
  });

  it("leaves a message that is not a field refusal whole", () => {
    expect(parseTemplateErrors("Validation error: the request body")).toBeNull();
  });
});
