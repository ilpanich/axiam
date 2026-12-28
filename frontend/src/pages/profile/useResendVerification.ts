import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { getApiErrorStatus } from "@/lib/apiError";
import { authService } from "@/services/auth";

/**
 * "Resend verification email" for the signed-in person, with its outcome.
 *
 * The authenticated self-service endpoint, not the public one: the public one
 * answers a constant 200 by design, so a button using it reports success
 * whether or not anything happened.
 */
export function useResendVerification() {
  const [message, setMessage] = useState<string | null>(null);
  const { mutate, isPending } = useMutation({
    mutationFn: () => authService.resendOwnVerification(),
    onSuccess: () => {
      setMessage(
        "Verification email sent. Please check your inbox — it may take a minute to arrive.",
      );
    },
    onError: (err: unknown) => {
      const status = getApiErrorStatus(err);
      setMessage(
        status === 409
          ? "This address is already verified, or this account cannot be sent a verification email."
          : status === 429
            ? "You have requested too many verification emails today. Try again tomorrow."
            : "Could not send the verification email. Try again later.",
      );
    },
  });
  return {
    message,
    isPending,
    setMessage,
    resend: () => {
      setMessage(null);
      mutate();
    },
  };
}
