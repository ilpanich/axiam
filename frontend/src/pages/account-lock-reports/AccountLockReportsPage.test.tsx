import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiMock, res } from "@/test/apiMock";

vi.mock("@/lib/api", () => ({ default: apiMock }));

import { AccountLockReportsPage } from "./AccountLockReportsPage";
import { setToastDispatch } from "@/hooks/useToast";
import { RESOLUTION_NOTE_MAX } from "@/services/accountLockReports";
import { renderWithProviders } from "@/test/renderWithProviders";

const openReport = {
  id: "r1",
  tenant_id: "t1",
  user_id: "u1",
  change_id: "c1",
  old_email: "owner@example.test",
  new_email: "thief@example.test",
  changed_at: "2026-12-01T10:00:00Z",
  reported_at: "2026-12-01T11:00:00Z",
  status: "open",
  resolved_at: null,
  resolved_by: null,
  resolution_note: null,
  previous_address_restored: true,
  current_email: "owner@example.test",
  lock_incomplete: false,
  outcome: null,
};

const resolvedReport = {
  ...openReport,
  id: "r2",
  old_email: "other@example.test",
  status: "resolved",
  resolved_at: "2026-12-02T09:00:00Z",
  resolved_by: "a1",
  resolution_note: "called the owner",
  outcome: "restore_previous",
};

const page = (items: unknown[]) =>
  res({ items, total: items.length, offset: 0, limit: 20 });

beforeEach(() => {
  vi.clearAllMocks();
});

describe("AccountLockReportsPage", () => {
  it("shows the address changes a report recorded, oldest first", async () => {
    const report = {
      ...openReport,
      address_history: [
        {
          changed_at: "2026-11-28T08:00:00Z",
          old_email: "first@example.test",
          new_email: "owner@example.test",
        },
        {
          changed_at: "2026-12-01T10:00:00Z",
          old_email: "owner@example.test",
          new_email: "thief@example.test",
        },
      ],
    };
    apiMock.get.mockResolvedValue(page([report]));
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    const list = within(screen.getByRole("dialog")).getByRole("list", {
      name: "Address changes before the report",
    });
    const rows = within(list).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("first@example.test to owner@example.test");
    expect(rows[1]).toHaveTextContent("owner@example.test to thief@example.test");
  });

  it("shows no history for a report that recorded none", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    expect(
      within(screen.getByRole("dialog")).queryByRole("list", {
        name: "Address changes before the report",
      }),
    ).not.toBeInTheDocument();
  });

  it("lists open reports by default", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    renderWithProviders(<AccountLockReportsPage />);
    expect(await screen.findByText("owner@example.test")).toBeInTheDocument();
    expect(screen.getByText("thief@example.test")).toBeInTheDocument();
    expect(apiMock.get).toHaveBeenCalledWith(
      "/api/v1/account-lock-reports",
      expect.objectContaining({ params: expect.objectContaining({ status: "open" }) }),
    );
  });

  it("asks for every status when 'All' is chosen", async () => {
    apiMock.get.mockResolvedValue(page([openReport, resolvedReport]));
    renderWithProviders(<AccountLockReportsPage />);
    await screen.findByText("owner@example.test");
    await userEvent.selectOptions(screen.getByLabelText("Status"), "all");
    await waitFor(() => {
      const last = apiMock.get.mock.calls.at(-1)!;
      expect(last[1].params.status).toBeUndefined();
    });
  });

  it("unlocks an open report with a chosen outcome and a resolution note", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    apiMock.post.mockResolvedValue(
      res({
        report: { ...openReport, status: "resolved" },
        account_status: "Active",
        password_reset_sent: true,
      }),
    );
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("thief@example.test")).toBeInTheDocument();

    // The reviewer must choose where the reset goes (O-7b) ...
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    expect(await within(dialog).findByText(/Choose where/)).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();

    // ... and a note is required: the decision must be on the record.
    await userEvent.click(within(dialog).getByLabelText(/The previous address/));
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    expect(await within(dialog).findByText(/Record why/)).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();

    await userEvent.type(within(dialog).getByLabelText("Resolution note *"), "verified by phone");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/account-lock-reports/r1/unlock", {
        outcome: "restore_previous",
        resolution_note: "verified by phone",
      }),
    );
  });

  it("can reject the report and send the reset to the reported address", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    apiMock.post.mockResolvedValue(
      res({
        report: { ...openReport, status: "resolved", outcome: "reject_report" },
        account_status: "Active",
        password_reset_sent: true,
      }),
    );
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    const dialog = screen.getByRole("dialog");
    await userEvent.click(within(dialog).getByLabelText(/The reported address/));
    await userEvent.type(within(dialog).getByLabelText("Resolution note *"), "owner moved");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    await waitFor(() =>
      expect(apiMock.post).toHaveBeenCalledWith("/api/v1/account-lock-reports/r1/unlock", {
        outcome: "reject_report",
        resolution_note: "owner moved",
      }),
    );
  });

  it("shows when the previous address was not restored and the lock is incomplete", async () => {
    apiMock.get.mockResolvedValue(
      page([
        {
          ...openReport,
          previous_address_restored: false,
          current_email: "thief@example.test",
          lock_incomplete: true,
        },
      ]),
    );
    renderWithProviders(<AccountLockReportsPage />);
    expect(await screen.findByText("(not restored)")).toBeInTheDocument();
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText(/No: it belongs to another account/)).toBeInTheDocument();
    expect(within(dialog).getByText(/No: the unlock finishes/)).toBeInTheDocument();
    expect(within(dialog).getAllByText("thief@example.test").length).toBeGreaterThan(0);
  });

  it("shows a resolved report without an unlock action", async () => {
    apiMock.get.mockResolvedValue(page([resolvedReport]));
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for other@example.test/ }),
    );
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("called the owner")).toBeInTheDocument();
    expect(
      within(dialog).queryByRole("button", { name: "Unlock and reset password" }),
    ).not.toBeInTheDocument();
  });

  async function openFirst() {
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    return screen.getByRole("dialog");
  }

  it("refuses a resolution note over the limit before sending anything", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    renderWithProviders(<AccountLockReportsPage />);
    const dialog = await openFirst();
    await userEvent.click(within(dialog).getByLabelText(/The previous address/));
    fireEvent.change(within(dialog).getByLabelText("Resolution note *"), {
      target: { value: "x".repeat(RESOLUTION_NOTE_MAX + 1) },
    });
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    expect(await within(dialog).findByText(/limited to/)).toBeInTheDocument();
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it("shows the server's refusal and keeps the dialog open when unlock fails", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    apiMock.post.mockRejectedValue({
      isAxiosError: true,
      response: { status: 409, data: { error: "conflict", message: "Report already resolved" } },
    });
    renderWithProviders(<AccountLockReportsPage />);
    const dialog = await openFirst();
    await userEvent.click(within(dialog).getByLabelText(/The previous address/));
    await userEvent.type(within(dialog).getByLabelText("Resolution note *"), "checked");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    expect(await within(dialog).findByText(/Report already resolved/)).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("tells the reviewer when no reset mail could be sent", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    apiMock.post.mockResolvedValue(
      res({
        report: { ...openReport, status: "resolved" },
        account_status: "Active",
        password_reset_sent: false,
      }),
    );
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderWithProviders(<AccountLockReportsPage />);
    const dialog = await openFirst();
    await userEvent.click(within(dialog).getByLabelText(/The previous address/));
    await userEvent.type(within(dialog).getByLabelText("Resolution note *"), "checked");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description: expect.stringMatching(/No reset mail could be sent/),
      }),
    );
  });

  it("does not send an inactive account to the forgotten-password page", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    apiMock.post.mockResolvedValue(
      res({
        report: { ...openReport, status: "resolved" },
        account_status: "Inactive",
        password_reset_sent: false,
      }),
    );
    const toastSpy = vi.fn();
    setToastDispatch(toastSpy);
    renderWithProviders(<AccountLockReportsPage />);
    const dialog = await openFirst();
    await userEvent.click(within(dialog).getByLabelText(/The previous address/));
    await userEvent.type(within(dialog).getByLabelText("Resolution note *"), "checked");
    await userEvent.click(within(dialog).getByRole("button", { name: "Unlock and reset password" }));
    await waitFor(() =>
      expect(toastSpy).toHaveBeenCalledWith({
        description:
          "Account unlocked. It is still inactive, so no reset mail was sent. Reactivate the account first; the user can then use the forgotten-password page.",
      }),
    );
  });

  it("closes the report dialog on Cancel without sending anything", async () => {
    apiMock.get.mockResolvedValue(page([openReport]));
    renderWithProviders(<AccountLockReportsPage />);
    const dialog = await openFirst();
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(apiMock.post).not.toHaveBeenCalled();
  });

  it.each([
    ["Inactive", "Inactive"],
    ["PendingVerification", "Pending verification"],
    [undefined, null],
    [null, null],
  ])("shows the status before the lock (%s)", async (previous_status, shown) => {
    apiMock.get.mockResolvedValue(page([{ ...openReport, previous_status }]));
    renderWithProviders(<AccountLockReportsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: /Review the report for owner@example.test/ }),
    );
    const dialog = screen.getByRole("dialog");
    const label = within(dialog).queryByText("Account status before the lock");
    if (shown === null) expect(label).toBeNull();
    else expect(label!.nextElementSibling).toHaveTextContent(shown!);
  });
});
