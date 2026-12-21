import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { EmailChangeReportPage } from "./EmailChangeReportPage";
import { renderWithProviders } from "@/test/renderWithProviders";

// O-7b: the secret travels in the fragment, which no server or proxy log sees.
const link = "/auth/email-change-report?tenant_id=t1&change_id=c1#token=abc";
// A link mailed before the change carried it in the query.
const legacyLink = "/auth/email-change-report?tenant_id=t1&change_id=c1&token=abc";

beforeEach(() => {
  vi.clearAllMocks();
});

describe("EmailChangeReportPage", () => {
  it("sends nothing when the page is merely opened", async () => {
    renderWithProviders(<EmailChangeReportPage />, { route: link });
    expect(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    ).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
    expect(apiMock.get).not.toHaveBeenCalled();
  });

  it("reports the change only on confirmation", async () => {
    apiMock.post.mockResolvedValue(res({ received: true }));
    renderWithProviders(<EmailChangeReportPage />, { route: link });
    await userEvent.click(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    );
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/email-change/report", {
        tenant_id: "t1",
        change_id: "c1",
        token: "abc",
      }),
    );
    expect(await screen.findByText("Thank you")).toBeInTheDocument();
  });

  it("reads the token from the URL fragment", async () => {
    apiMock.post.mockResolvedValue(res({ received: true }));
    renderWithProviders(<EmailChangeReportPage />, { route: link });
    await userEvent.click(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    );
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/email-change/report", {
        tenant_id: "t1",
        change_id: "c1",
        token: "abc",
      }),
    );
  });

  it("still accepts a link that carries the token in the query", async () => {
    apiMock.post.mockResolvedValue(res({ received: true }));
    renderWithProviders(<EmailChangeReportPage />, { route: legacyLink });
    await userEvent.click(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    );
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/auth/email-change/report", {
        tenant_id: "t1",
        change_id: "c1",
        token: "abc",
      }),
    );
  });

  it("does not tell the visitor an administrator will mail the disputed address", async () => {
    apiMock.post.mockResolvedValue(res({ received: true }));
    renderWithProviders(<EmailChangeReportPage />, { route: link });
    await userEvent.click(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    );
    expect(await screen.findByText("Thank you")).toBeInTheDocument();
    expect(screen.queryByText(/contact you at this address/)).not.toBeInTheDocument();
  });

  it("answers the same when the request fails", async () => {
    apiMock.post.mockRejectedValue(new Error("network"));
    renderWithProviders(<EmailChangeReportPage />, { route: link });
    await userEvent.click(
      await screen.findByRole("button", { name: /Lock my account and report the change/ }),
    );
    expect(await screen.findByText("Thank you")).toBeInTheDocument();
  });

  it("says the link is incomplete when a parameter is missing", async () => {
    renderWithProviders(<EmailChangeReportPage />, {
      route: "/auth/email-change-report?tenant_id=t1#token=abc",
    });
    expect(await screen.findByText("Incomplete link")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Lock my account/ })).not.toBeInTheDocument();
  });
});
