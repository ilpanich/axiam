import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { isAxiosError } from "axios";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getApiErrorStatus } from "@/lib/apiError";
import type { FactorProof } from "@/services/factorProof";
import { userService } from "@/services/users";
import {
  classifyWebauthnError,
  isWebauthnSupported,
  webauthnErrorMessage,
  webauthnService,
  type WebauthnFailure,
} from "@/services/webauthn";
import { useAuthStore } from "@/stores/auth";

export interface SecondFactorTexts {
  codeLabel: string;
  /** Each code works once, the one used to sign in included. */
  codeHelp: string;
  /** Beside a code field: what an empty one means. */
  orKey: string;
  keyOnly: string;
  missing: string;
  keyUnsupported: string;
  ceremony: (failure: WebauthnFailure) => string;
}

const ENGLISH: SecondFactorTexts = {
  codeLabel: "Code from your authenticator app",
  codeHelp: "Each code works once. If you have just used one, wait for the next.",
  orKey: "Leave the code empty to use your passkey or security key.",
  keyOnly: "You will be asked for your passkey or security key.",
  missing: "Enter a code from your authenticator app.",
  keyUnsupported:
    "This browser cannot use your passkey or security key. Use another browser, or ask your administrator to reset your second factor.",
  ceremony: webauthnErrorMessage,
};

/** Nothing was sent: the person has to type a code or use another browser. */
class SecondFactorMissing extends Error {}

/**
 * Asks the signed-in person for a second factor their account has (TA-30).
 *
 * `field` goes into the form of the change, and is `null` for an account
 * without a factor. `collect` turns it into the `factor_proof` of the request,
 * which runs the WebAuthn ceremony when there is no code; call it from the
 * submit handler. `failure` is the sentence for an error of `collect`, and
 * `null` for an answer of the server.
 */
export function useSecondFactor({
  id,
  texts = ENGLISH,
}: {
  /** The input's id: unique on the page. */
  id: string;
  texts?: SecondFactorTexts;
}) {
  const userId = useAuthStore((s) => s.user?.id);
  const [code, setCode] = useState("");
  const { data: methods = [] } = useQuery({
    queryKey: ["mfaMethods", userId],
    queryFn: () => userService.listMfaMethods(userId!),
    enabled: !!userId,
  });
  const hasCode = methods.some((m) => m.method_type === "Totp");
  const hasKey = methods.some((m) => m.method_type !== "Totp");

  const collect = async (): Promise<FactorProof | undefined> => {
    if (hasCode && code) {
      setCode("");
      return { totp_code: code };
    }
    if (!hasKey) {
      if (hasCode) throw new SecondFactorMissing(texts.missing);
      return undefined;
    }
    if (!isWebauthnSupported()) {
      throw new SecondFactorMissing(hasCode ? texts.missing : texts.keyUnsupported);
    }
    return webauthnService.proveFactor();
  };

  const failure = (err: unknown): string | null => {
    if (err instanceof SecondFactorMissing) return err.message;
    // An answer of the server, or none at all.
    if (isAxiosError(err) || getApiErrorStatus(err) !== undefined) return null;
    return texts.ceremony(classifyWebauthnError(err));
  };

  let field: ReactNode = null;
  if (hasCode) {
    field = (
      <div className="space-y-2">
        <Label htmlFor={id}>{texts.codeLabel}</Label>
        <Input
          id={id}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          aria-describedby={`${id}-help`}
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
        />
        <p id={`${id}-help`} className="text-xs text-muted-foreground">
          {texts.codeHelp}
          {hasKey && ` ${texts.orKey}`}
        </p>
      </div>
    );
  } else if (hasKey) {
    field = <p className="text-xs text-muted-foreground">{texts.keyOnly}</p>;
  }

  return { needed: hasCode || hasKey, field, collect, failure, clear: () => setCode("") };
}
