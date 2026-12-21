import { useState } from "react";

import { Button } from "@/components/ui/button";
import { useTenantSwitch } from "@/hooks/useTenantSwitch";
import { getApiErrorStatus } from "@/lib/apiError";
import { useAuthStore } from "@/stores/auth";

/**
 * Why a tenant panel could not load, in words an operator can act on.
 *
 * The panels now name the tenant they show (see `actingTenantConfig`), so a 403
 * means the server really does refuse this operator for this tenant — no reach
 * into it, no permission in it, or the tenant is suspended. The raw axios text
 * ("Request failed with status code 403") says none of that, so it is not shown.
 *
 * "Switch to this tenant" is offered only to an organization-level principal,
 * the only kind for which the topbar switcher exists, and it does exactly what
 * choosing the tenant in that dropdown does.
 */
export function TenantPanelLoadError({
  error,
  tenantId,
  tenantName,
  what,
}: {
  error: unknown;
  tenantId: string;
  tenantName?: string;
  /** "security overrides" / "email overrides". */
  what: string;
}) {
  const switchTenant = useTenantSwitch();
  const canSwitch = useAuthStore((s) => s.user?.organization_level === true);
  const [switching, setSwitching] = useState(false);
  const forbidden = getApiErrorStatus(error) === 403;

  return (
    <div className="glass-card max-w-2xl">
      <p role="alert" className="text-sm text-destructive">
        {forbidden
          ? `You don\u2019t have access to manage this tenant\u2019s overrides. Your account is not permitted to act on ${tenantName ?? "this tenant"}, or the tenant is suspended.`
          : `Could not load this tenant\u2019s ${what}. Try again, and if it persists check the server logs.`}
      </p>
      {forbidden && canSwitch && (
        <Button
          type="button"
          variant="outline"
          className="mt-3"
          disabled={switching}
          onClick={() => {
            setSwitching(true);
            void switchTenant(tenantId, tenantName ?? null).finally(() =>
              setSwitching(false),
            );
          }}
        >
          Switch to this tenant
        </Button>
      )}
    </div>
  );
}
