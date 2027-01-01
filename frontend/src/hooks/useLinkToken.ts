import { useEffect, useState } from "react";
import { useLocation, useSearchParams } from "react-router";

/**
 * The secret a mailed link carries, as `token`.
 *
 * Links carry it in the fragment, which no server, proxy or `Referer` sees;
 * links sent before 1.10.0 carry it in the query. It is read once, kept in
 * component state (so a retry works) and taken out of the address bar at once.
 */
export function useLinkToken(): string | null {
  const { hash } = useLocation();
  const [searchParams] = useSearchParams();
  const [token] = useState(
    () =>
      new URLSearchParams(hash.replace(/^#/, "")).get("token") ??
      searchParams.get("token")
  );

  useEffect(() => {
    const url = new URL(window.location.href);
    url.searchParams.delete("token");
    url.hash = "";
    // The state is the router's own; keep it.
    window.history.replaceState(window.history.state, "", url);
  }, []);

  return token;
}
