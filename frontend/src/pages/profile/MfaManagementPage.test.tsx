import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

// C1: the WebAuthn ceremony itself is browser API surface jsdom does not
// implement, so the thin helper around it is mocked and the page's own
// behaviour (feature gating, naming, error copy, cache invalidation) is what
// gets tested. The ceremony's *contract* with the server is covered by
// services/webauthn.test.ts.
const registerMock = vi.fn();
const proveMock = vi.fn();
let webauthnSupported = true;
vi.mock("@/services/webauthn", async () => {
  const actual = await vi.importActual<typeof import("@/services/webauthn")>(
    "@/services/webauthn",
  );
  return {
    ...actual,
    isWebauthnSupported: () => webauthnSupported,
    webauthnService: {
      register: (...a: unknown[]) => registerMock(...a),
      proveFactor: () => proveMock(),
    },
  };
});

import { MfaManagementPage } from "./MfaManagementPage";
import { renderWithProviders } from "@/test/renderWithProviders";
import { dropStepUpToken, heldStepUpToken, holdStepUpToken } from "@/services/factorProof";
import { useAuthStore, type AuthUser } from "@/stores/auth";

const user: AuthUser = {
  id: "u1",
  username: "admin",
  email: "a@x.io",
  permissions: ["*"],
  tenant_id: "t1",
  tenantSlug: "acme",
  orgSlug: "acme-org",
};

const CODE = "Code from your authenticator app";
/** Most answers are for the MFA methods; the linked providers are `linked`. */
const answerGet = (found: unknown, linked: unknown = { links: [], providers: [] }) =>
  apiMock.get.mockImplementation((url: string) =>
    Promise.resolve(res(url.endsWith("/federation-links") ? linked : found)),
  );
const refused = (status: number, data: object) =>
  Object.assign(new Error(String(status)), { isAxiosError: true, response: { status, data } });
const SECOND_FACTOR = refused(403, {
  error: "step_up_required",
  reason_code: "second_factor",
  message: "This account has a second factor.",
});

const methods = [
  { method_id: "m1", method_type: "Totp", name: "Phone authenticator", created_at: "2026-01-01T00:00:00Z" },
];

beforeEach(() => {
  vi.clearAllMocks();
  webauthnSupported = true;
  // `classifyWebauthnError` consults the REAL feature detection (it is
  // deliberately not mocked — its whole job is to say "unsupported" when the
  // browser cannot do WebAuthn at all). jsdom has no PublicKeyCredential, so
  // the error-classification tests need one present or every failure would
  // classify as "unsupported" regardless of its DOMException name.
  Object.defineProperty(window, "PublicKeyCredential", {
    value: function PublicKeyCredential() {},
    configurable: true,
    writable: true,
  });
  useAuthStore.setState({
    user,
    tenantSlug: "acme",
    orgSlug: "acme-org",
    isAuthenticated: true,
    isInitializing: false,
  });
});

afterEach(() => {
  useAuthStore.setState({
    user: null,
    tenantSlug: null,
    orgSlug: null,
    isAuthenticated: false,
    isInitializing: true,
  });
});

describe("MfaManagementPage", () => {
  it("shows the signature algorithm of a passkey that records one", async () => {
    answerGet([
        ...methods,
        {
          method_id: "m2",
          method_type: "Passkey",
          name: "Laptop",
          created_at: "2026-01-01T00:00:00Z",
          algorithm: "ES256",
        },
      ]);
    renderWithProviders(<MfaManagementPage />);
    expect(await screen.findByText("ES256")).toBeInTheDocument();
  });

  it("renders registered MFA methods", async () => {
    answerGet(methods);
    renderWithProviders(<MfaManagementPage />);
    expect(await screen.findByText("Phone authenticator")).toBeInTheDocument();
    expect(screen.getByText("TOTP")).toBeInTheDocument();
    expect(apiMock.get).toHaveBeenCalledWith("/api/v1/users/u1/mfa-methods");
  });

  it("shows the empty state when there are no methods", async () => {
    answerGet([]);
    renderWithProviders(<MfaManagementPage />);
    expect(
      await screen.findByText(/No MFA methods registered/)
    ).toBeInTheDocument();
  });

  it("starts TOTP setup, opens the dialog, and confirms with a valid code", async () => {
    answerGet([]);
    apiMock.post.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/mfa/enroll") {
        return Promise.resolve(
          res({ secret_base32: "ABC123SECRET", totp_uri: "otpauth://totp/test" })
        );
      }
      if (url === "/api/v1/auth/mfa/confirm") {
        return Promise.resolve(res(undefined));
      }
      return Promise.reject(new Error("unexpected " + url));
    });

    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );

    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("ABC123SECRET")).toBeInTheDocument();

    const codeInput = within(dialog).getByLabelText("Verification Code");
    await userEvent.type(codeInput, "123456");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));

    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/confirm", {
        totp_code: "123456",
        current_password: "pw-123",
      })
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("shows an error alert when starting TOTP setup fails", async () => {
    answerGet([]);
    apiMock.post.mockRejectedValue(new Error("network down"));
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );
    expect(
      await screen.findByText("Failed to start TOTP setup. Please try again.")
    ).toBeInTheDocument();
  });

  it("surfaces a confirm error inside the dialog and keeps it open", async () => {
    answerGet([]);
    apiMock.post.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/mfa/enroll") {
        return Promise.resolve(
          res({ secret_base32: "SECRETXYZ", totp_uri: "otpauth://totp/test2" })
        );
      }
      if (url === "/api/v1/auth/mfa/confirm") {
        return Promise.reject({
          isAxiosError: true,
          response: { data: { message: "Invalid code." } },
        });
      }
      return Promise.reject(new Error("unexpected " + url));
    });

    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Verification Code"), "000000");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));

    expect(await screen.findByText("Invalid code.")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  // Regression: the confirm handler rendered `response.data.message` with no
  // redaction. The TOTP enrolment dialog carries a shared secret, so a body
  // echoing it would have put that secret on screen.
  it("redacts a credential echoed in the confirm error", async () => {
    answerGet([]);
    apiMock.post.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/mfa/enroll") {
        return Promise.resolve(
          res({ secret_base32: "SECRETXYZ", totp_uri: "otpauth://totp/test4" })
        );
      }
      if (url === "/api/v1/auth/mfa/confirm") {
        return Promise.reject({
          isAxiosError: true,
          response: { data: { message: 'rejected {"secret":"SECRETXYZ"}' } },
        });
      }
      return Promise.reject(new Error("unexpected " + url));
    });

    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Verification Code"), "000000");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));

    expect(await within(dialog).findByText(/redacted/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/SECRETXYZ"/)).not.toBeInTheDocument();
  });

  it("closes the TOTP dialog via Cancel and clears state", async () => {
    answerGet([]);
    apiMock.post.mockResolvedValue(
      res({ secret_base32: "SECRET2", totp_uri: "otpauth://totp/test3" })
    );
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  // SB-08: removing a factor from one's own account carries the step-up.
  it("deletes an MFA method after confirmation, with the current password", async () => {
    answerGet(methods);
    apiMock.delete.mockResolvedValue(res(undefined));
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(await screen.findByRole("button", { name: "Remove Phone authenticator" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/Remove "Phone authenticator"/)).toBeInTheDocument();
    // TA-30: not without the factor the account has; the field is on the page.
    await userEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    expect(
      await within(dialog).findByText("Enter a code from your authenticator app."),
    ).toBeInTheDocument();
    expect(apiMock.delete).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await userEvent.type(screen.getByLabelText(CODE), "111222");
    await userEvent.click(screen.getByRole("button", { name: "Remove Phone authenticator" }));
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Remove" }),
    );
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith("/api/v1/users/u1/mfa-methods/m1", {
        data: { current_password: "pw-123", factor_proof: { totp_code: "111222" } },
      })
    );
  });

  it("does not send a delete without the current password (SB-08)", async () => {
    answerGet(methods);
    renderWithProviders(<MfaManagementPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Remove Phone authenticator" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    expect(
      await within(dialog).findByText(/Enter your current password/)
    ).toBeInTheDocument();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  // Wave-3 review H1: the first factor needs the step-up too, so the field is
  // shown before any factor exists (rewritten from "asks for no password
  // while the account has no factor", which pinned the old behaviour).
  it("asks for the current password for the first factor too (H1)", async () => {
    answerGet([]);
    apiMock.post.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/mfa/enroll") {
        return Promise.resolve(
          res({ secret_base32: "ABC123SECRET", totp_uri: "otpauth://totp/test" })
        );
      }
      if (url === "/api/v1/auth/mfa/confirm") {
        return Promise.resolve(res(undefined));
      }
      return Promise.reject(new Error("unexpected " + url));
    });
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(screen.getByRole("button", { name: "Set up TOTP Authenticator" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Verification Code"), "123456");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/confirm", {
        totp_code: "123456",
        current_password: "pw-123",
      })
    );
  });

  it("clears the current password when the server refuses the change (H1)", async () => {
    answerGet(methods);
    apiMock.delete.mockRejectedValue(
      Object.assign(new Error("401"), {
        isAxiosError: true,
        response: { status: 401, data: { error: "authentication_failed", message: "invalid credentials" } },
      })
    );
    renderWithProviders(<MfaManagementPage />);
    const field = await screen.findByLabelText("Current password");
    await userEvent.type(field, "wrong-pw");
    await userEvent.type(await screen.findByLabelText(CODE), "111222");
    await userEvent.click(screen.getByRole("button", { name: "Remove Phone authenticator" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(apiMock.delete).toHaveBeenCalled());
    await waitFor(() => expect(screen.getByLabelText("Current password")).toHaveValue(""));
  });

  it("replaces the authenticator only with the password and the present one (SB-08, TA-30)", async () => {
    answerGet(methods);
    apiMock.post.mockImplementation((url: string) => {
      if (url === "/api/v1/auth/mfa/enroll") {
        return Promise.resolve(
          res({ secret_base32: "ABC123SECRET", totp_uri: "otpauth://totp/test" })
        );
      }
      if (url === "/api/v1/auth/mfa/confirm") {
        return Promise.resolve(res(undefined));
      }
      return Promise.reject(new Error("unexpected " + url));
    });
    renderWithProviders(<MfaManagementPage />);

    // Without the password the enrolment does not even start.
    await userEvent.click(
      await screen.findByRole("button", { name: "Set up TOTP Authenticator" })
    );
    expect(await screen.findByText(/Enter your current password/)).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();

    await userEvent.type(screen.getByLabelText("Current password"), "pw-123");
    await userEvent.click(screen.getByRole("button", { name: "Set up TOTP Authenticator" }));
    const dialog = await screen.findByRole("dialog");
    // The dialog moves the focus to the new code as it opens.
    await waitFor(() => expect(within(dialog).getByLabelText("Verification Code")).toHaveFocus());
    await userEvent.type(within(dialog).getByLabelText("Verification Code"), "123456");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    expect(
      await within(dialog).findByText("Enter a code from your authenticator app."),
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalledWith("/api/v1/auth/mfa/confirm", expect.anything());
    await userEvent.type(within(dialog).getByLabelText(CODE), "111222");
    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/mfa/confirm", {
        totp_code: "123456",
        current_password: "pw-123",
        factor_proof: { totp_code: "111222" },
      })
    );
  });

  it("keeps the password and asks for the factor when the server wants it (TA-30)", async () => {
    // The factor was added elsewhere: this page did not know of it.
    answerGet([]);
    registerMock.mockRejectedValue(SECOND_FACTOR);
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    expect(screen.queryByLabelText(CODE)).toBeNull();
    answerGet(methods);
    await userEvent.click(await screen.findByRole("button", { name: /add a passkey/i }));
    expect(await screen.findByLabelText(CODE)).toBeInTheDocument();
    expect(screen.getByText("This account has a second factor.")).toBeInTheDocument();
    expect(screen.getByLabelText("Current password")).toHaveValue("pw-123");
  });

  describe("an account without a password (TA-30)", () => {
    const linked = {
      links: [{ id: "l1", provider_name: "Okta", can_step_up: true }],
      providers: [],
      step_up: "provider",
    };
    afterEach(dropStepUpToken);

    it("offers a new sign-in at the provider in place of the password", async () => {
      answerGet(methods, linked);
      renderWithProviders(<MfaManagementPage />);
      expect(await screen.findByRole("button", { name: /Okta/ })).toBeInTheDocument();
      expect(screen.queryByLabelText("Current password")).toBeNull();
      await userEvent.click(screen.getByRole("button", { name: /add a passkey/i }));
      expect(await screen.findByText(/Confirm that it is you before/)).toBeInTheDocument();
      expect(registerMock).not.toHaveBeenCalled();
    });

    it("sends the held token once, with the factor", async () => {
      answerGet(methods, linked);
      holdStepUpToken("step-up", 300);
      registerMock.mockResolvedValue(undefined);
      renderWithProviders(<MfaManagementPage />);
      expect(await screen.findByText(/You signed in again/)).toBeInTheDocument();
      await userEvent.type(await screen.findByLabelText(CODE), "111222");
      await userEvent.click(screen.getByRole("button", { name: /add a passkey/i }));
      await waitFor(() =>
        expect(registerMock).toHaveBeenCalledWith("Passkey", "platform", {
          step_up_token: "step-up",
          factor_proof: { totp_code: "111222" },
        }),
      );
      await waitFor(() => expect(heldStepUpToken()).toBeNull());
      expect(await screen.findByRole("button", { name: /Okta/ })).toBeInTheDocument();
    });

    it("says what to do when no provider can confirm", async () => {
      answerGet(methods, { ...linked, step_up: "unavailable", first_password: "administrator" });
      renderWithProviders(<MfaManagementPage />);
      expect(await screen.findByText(/administrator/i, { selector: "[role=status]" })).toBeInTheDocument();
      expect(screen.queryByLabelText("Current password")).toBeNull();
    });
  });

  it("closes the delete confirm dialog on cancel without deleting", async () => {
    answerGet(methods);
    renderWithProviders(<MfaManagementPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Remove Phone authenticator" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it("no longer advertises passkeys as unavailable (C1)", async () => {
    answerGet([]);
    renderWithProviders(<MfaManagementPage />);

    await screen.findByText("Passkeys & security keys");
    // The panel used to be a disabled "Coming soon" teaser while the server
    // had shipped the full ceremonies for releases. Asserting its absence is
    // what stops it coming back.
    expect(screen.queryByText(/coming soon/i)).not.toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// C1 — passkeys & security keys
// ---------------------------------------------------------------------------

describe("MfaManagementPage — passkeys (C1)", () => {
  it("offers both enrolment flows when the browser supports WebAuthn", async () => {
    answerGet([]);
    renderWithProviders(<MfaManagementPage />);

    expect(
      await screen.findByRole("button", { name: /add a passkey/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /add a security key/i }),
    ).toBeInTheDocument();
  });

  it("hides the buttons and explains why on an unsupported browser", async () => {
    webauthnSupported = false;
    answerGet([]);
    renderWithProviders(<MfaManagementPage />);

    expect(
      await screen.findByText(/does not support passkeys/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /add a passkey/i }),
    ).not.toBeInTheDocument();
  });

  it("registers a platform authenticator when 'Add a passkey' is used", async () => {
    answerGet([]);
    registerMock.mockResolvedValue(undefined);
    renderWithProviders(<MfaManagementPage />);

    // H1: the first passkey carries the step-up too.
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: /add a passkey/i }),
    );

    await waitFor(() =>
      expect(registerMock).toHaveBeenCalledWith("Passkey", "platform", { current_password: "pw-123" }),
    );
  });

  // F-03: every account has a password to type here, a directory account its
  // directory one, so an empty field is never sent.
  it("does not register a first passkey without the current password", async () => {
    answerGet([]);
    renderWithProviders(<MfaManagementPage />);

    await userEvent.click(
      await screen.findByRole("button", { name: /add a passkey/i }),
    );

    expect(await screen.findByText(/Enter your current password to/)).toBeInTheDocument();
    expect(registerMock).not.toHaveBeenCalled();
  });

  it("registers a cross-platform authenticator for a security key", async () => {
    answerGet([]);
    registerMock.mockResolvedValue(undefined);
    renderWithProviders(<MfaManagementPage />);

    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: /add a security key/i }),
    );

    await waitFor(() =>
      expect(registerMock).toHaveBeenCalledWith("Security key", "cross-platform", {
        current_password: "pw-123",
      }),
    );
  });

  it("numbers additional credentials so they can be told apart later", async () => {
    answerGet([
        { method_id: "m1", method_type: "Totp", name: "Phone", created_at: "2026-01-01T00:00:00Z" },
        { method_id: "m2", method_type: "Passkey", name: "Passkey", created_at: "2026-01-01T00:00:00Z" },
      ]);
    registerMock.mockResolvedValue(undefined);
    renderWithProviders(<MfaManagementPage />);

    // SB-08: the account already holds factors, so the step-up goes with it,
    // and TA-30: a proof of one of them.
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.type(await screen.findByLabelText(CODE), "111222");
    await userEvent.click(
      await screen.findByRole("button", { name: /add a passkey/i }),
    );

    // One existing WebAuthn credential (the TOTP row does not count), so the
    // next one is #2 — "Passkey" twice in the list would be useless.
    await waitFor(() =>
      expect(registerMock).toHaveBeenCalledWith("Passkey 2", "platform", {
        current_password: "pw-123",
        factor_proof: { totp_code: "111222" },
      }),
    );
  });

  it("shows actionable copy when the user cancels the ceremony", async () => {
    answerGet([]);
    const err = new Error("nope");
    err.name = "NotAllowedError";
    registerMock.mockRejectedValue(err);
    renderWithProviders(<MfaManagementPage />);

    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: /add a passkey/i }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/cancelled or timed out/i);
  });

  it("explains a duplicate credential rather than showing a generic error", async () => {
    answerGet([]);
    const err = new Error("dup");
    err.name = "InvalidStateError";
    registerMock.mockRejectedValue(err);
    renderWithProviders(<MfaManagementPage />);

    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(
      await screen.findByRole("button", { name: /add a security key/i }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(/already registered/i);
  });

  it("removes a passkey by its credential id, never /undefined", async () => {
    // Regression: the page read `id`, which the server never sends — the wire
    // field is `method_id` — so every DELETE went to `.../mfa-methods/undefined`.
    const credentialId = "5b1c8f0e-6a0e-4c2b-9d7f-2f1e7c3a9b10";
    answerGet([
        { method_id: credentialId, method_type: "Passkey", name: "MacBook", created_at: "2026-01-01T00:00:00Z", last_used_at: null },
      ]);
    apiMock.delete.mockResolvedValue(res(undefined));
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(await screen.findByRole("button", { name: "Remove MacBook" }));
    // TA-30: the only factor is a key, so the ceremony runs at the submit.
    const proof = { state_token: "s", response: { id: "cred" } };
    proveMock.mockResolvedValue(proof);
    await userEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Remove" }));
    await waitFor(() =>
      expect(apiMock.delete).toHaveBeenCalledWith(`/api/v1/users/u1/mfa-methods/${credentialId}`, {
        data: { current_password: "pw-123", factor_proof: proof },
      })
    );
  });

  it("removes nothing when the ceremony is cancelled (TA-30)", async () => {
    answerGet([{ method_id: "m2", method_type: "Passkey", name: "MacBook", created_at: "2026-01-01T00:00:00Z" }]);
    proveMock.mockRejectedValue(Object.assign(new Error("nope"), { name: "NotAllowedError" }));
    renderWithProviders(<MfaManagementPage />);
    await userEvent.type(await screen.findByLabelText("Current password"), "pw-123");
    await userEvent.click(await screen.findByRole("button", { name: "Remove MacBook" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Remove" }));
    expect(await within(dialog).findByText(/cancelled or timed out/i)).toBeInTheDocument();
    expect(apiMock.delete).not.toHaveBeenCalled();
  });

  it("distinguishes passkeys from security keys in the list", async () => {
    answerGet([
        { method_id: "m1", method_type: "Passkey", name: "MacBook", created_at: "2026-01-01T00:00:00Z" },
        { method_id: "m2", method_type: "SecurityKey", name: "YubiKey", created_at: "2026-01-01T00:00:00Z" },
      ]);
    renderWithProviders(<MfaManagementPage />);

    // A user deciding what to remove needs to tell the rows apart; one
    // "WEBAUTHN" badge on both would make that guesswork.
    expect(await screen.findByText("Passkey")).toBeInTheDocument();
    expect(screen.getByText("Security key")).toBeInTheDocument();
  });
});
