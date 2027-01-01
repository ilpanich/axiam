import { Check, X } from "lucide-react";
import { cn } from "@/lib/utils";

export interface PasswordPolicyCheckerProps {
  password: string;
  minLength?: number;
  requireComplexity?: boolean;
}

interface PolicyRule {
  label: string;
  test: (pw: string) => boolean;
}

// The lowest minimum any tenant has. The server asks for 15 unless the tenant
// enforces MFA, which this page does not know, so the label says both.
const LOWEST_MINIMUM = 12;

function buildPolicyRules(
  minLength: number,
  requireComplexity: boolean,
  label = `At least ${minLength} characters`,
): PolicyRule[] {
  const rules: PolicyRule[] = [
    {
      label,
      test: (pw) => pw.length >= minLength,
    },
  ];
  if (requireComplexity) {
    rules.push(
      {
        label: "At least one uppercase letter",
        test: (pw) => /[A-Z]/.test(pw),
      },
      {
        label: "At least one lowercase letter",
        test: (pw) => /[a-z]/.test(pw),
      },
      { label: "At least one digit", test: (pw) => /[0-9]/.test(pw) },
      {
        label: "At least one special character",
        test: (pw) => /[^A-Za-z0-9]/.test(pw),
      },
    );
  }
  return rules;
}

// eslint-disable-next-line react-refresh/only-export-components
export function checkPasswordPolicy(
  password: string,
  minLength = LOWEST_MINIMUM,
  requireComplexity = true,
): boolean {
  return buildPolicyRules(minLength, requireComplexity).every((rule) =>
    rule.test(password),
  );
}

export function PasswordPolicyChecker({
  password,
  minLength,
  requireComplexity = true,
}: PasswordPolicyCheckerProps) {
  const rules =
    minLength === undefined
      ? buildPolicyRules(
          LOWEST_MINIMUM,
          requireComplexity,
          "At least 15 characters (12 where multi-factor sign-in is required)",
        )
      : buildPolicyRules(minLength, requireComplexity);
  return (
    <ul className="space-y-1.5" aria-label="Password requirements">
      {rules.map((rule) => {
        const met = rule.test(password);
        return (
          <li
            key={rule.label}
            className={cn(
              "flex items-center gap-2 text-sm transition-colors duration-200",
              met ? "text-emerald-400" : "text-destructive/80",
            )}
          >
            <span
              className={cn(
                "flex h-4 w-4 items-center justify-center rounded-full transition-all duration-200",
                met
                  ? "bg-emerald-400/20 text-emerald-400"
                  : "bg-destructive/10 text-destructive/80",
              )}
              aria-hidden="true"
            >
              {met ? (
                <Check size={10} strokeWidth={3} />
              ) : (
                <X size={10} strokeWidth={3} />
              )}
            </span>
            <span>{rule.label}</span>
          </li>
        );
      })}
    </ul>
  );
}
