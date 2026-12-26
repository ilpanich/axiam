import { res } from "@/test/apiMock";
import type { SsoLoginHop } from "@/services/ssoLogin";

export const OFFER = "offer-token-abcdefghijklmnopqrstuvwxyz012345";
export const HOP: SsoLoginHop = { returnTo: "/oauth2/authorize?client_id=app" };
export const OFFER_URL = "/api/v1/auth/federation/link-offer";
export const COMPLETE_URL = "/api/v1/users/me/federation-links/offer/complete";

export const offerInfo = {
  provider_name: "GitHub",
  provider_kind: "github",
  external_account: "ada@example.com",
  external_name: "octo-ada",
  email: "ada@example.com",
  org_slug: "acme",
  tenant_slug: "default",
  expires_in_secs: 900,
};

export const linked = res({
  link: { id: "l1", provider_name: "GitHub" },
  already_linked: false,
});

export const refusal = (status: number, data: Record<string, unknown> = {}) => ({
  isAxiosError: true,
  response: { status, data },
});

export const me = res({
  user: { id: "u1", username: "bob", email: "bob@example.com", tenant_id: "t1" },
  permissions: [],
});

/** Everything the browser stored, to assert nothing secret is in it. */
export const storedText = () =>
  Object.keys(sessionStorage)
    .map((k) => `${k}=${sessionStorage.getItem(k)}`)
    .join(";");
