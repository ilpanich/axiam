import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { type ReactElement } from "react";
import { BrowserRouter } from "react-router";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { ResetPasswordPage } from "./ResetPasswordPage";
import { VerifyEmailPage } from "./VerifyEmailPage";
import { EmailChangeReportPage } from "./EmailChangeReportPage";

// B-03: a mailed link carries its secret in the fragment; links sent before
// 1.10.0 carry it in the query. Either way the page takes it out of the address
// bar as it loads. A real `BrowserRouter`, so the bar is the window's own.

const STRONG_PASSWORD = "Str0ng!Passw0rd";

function open(url: string, page: ReactElement) {
  window.history.pushState(null, "", url);
  return render(<BrowserRouter>{page}</BrowserRouter>);
}

const bar = () => window.location.search + window.location.hash;

const FORMS = [
  ["in the fragment", "?tenant_id=ten-1#token=tok-1"],
  ["in the query, as mails sent before carry it", "?token=tok-1&tenant_id=ten-1"],
] as const;

beforeEach(() => {
  vi.clearAllMocks();
});

describe.each(FORMS)("a link with its token %s", (_name, link) => {
  it("reset password: clears the bar on load, and a retry still works", async () => {
    // The OPAQUE probe answers 404 (tenant without it); the first confirm fails.
    let confirms = 0;
    apiMock.post.mockImplementation((url: string) => {
      if (url.includes("/opaque/")) return Promise.reject({ response: { status: 404 } });
      return ++confirms === 1
        ? Promise.reject({ response: { status: 500 } })
        : Promise.resolve(res(undefined));
    });
    open(`/auth/reset-password${link}`, <ResetPasswordPage />);
    await waitFor(() => expect(bar()).not.toContain("tok-1"));

    const submit = async () => {
      await userEvent.clear(screen.getByLabelText("New Password"));
      await userEvent.type(screen.getByLabelText("New Password"), STRONG_PASSWORD);
      await userEvent.clear(screen.getByLabelText("Confirm Password"));
      await userEvent.type(screen.getByLabelText("Confirm Password"), STRONG_PASSWORD);
      await userEvent.click(screen.getByRole("button", { name: "Reset Password" }));
    };
    await submit();
    await screen.findByText(/invalid or has expired/);
    await submit();
    await screen.findByText("Password reset successfully");

    const sent = apiMock.post.mock.calls.filter((c) => c[0].endsWith("/reset/confirm"));
    expect(sent).toHaveLength(2);
    expect(sent[1][1]).toMatchObject({ token: "tok-1", tenant_id: "ten-1" });
  });

  it("verify email: sends the token and clears the bar before the answer", async () => {
    apiMock.post.mockReturnValue(new Promise(() => {}));
    open(`/auth/verify-email${link}`, <VerifyEmailPage />);

    await waitFor(() => expect(apiMock.post).toHaveBeenCalled());
    expect(apiMock.post.mock.calls[0][1]).toMatchObject({
      token: "tok-1",
      tenant_id: "ten-1",
    });
    expect(bar()).not.toContain("tok-1");
  });

  it("email-change report: clears the bar on load and keeps the token", async () => {
    apiMock.post.mockResolvedValue(res(undefined));
    open(
      `/auth/email-change-report${link.replace("?", "?change_id=c-1&")}`,
      <EmailChangeReportPage />
    );
    await waitFor(() => expect(bar()).not.toContain("tok-1"));
    expect(apiMock.post).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button"));
    await waitFor(() => expect(apiMock.post).toHaveBeenCalled());
    expect(JSON.stringify(apiMock.post.mock.calls[0])).toContain("tok-1");
  });
});
