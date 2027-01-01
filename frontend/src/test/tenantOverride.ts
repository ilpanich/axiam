import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * A stored override that sets every member the server's contract knows, plus
 * one this console does not, for the tests that check a save keeps them all.
 * Read from OpenAPI, so a new member is covered without editing a test.
 */
export function fullStoredOverride(): Record<string, unknown> {
  const spec = JSON.parse(
    readFileSync(resolve(__dirname, "../../../sdks/openapi.json"), "utf8")
  ) as {
    components: { schemas: { TenantSettingsOverride: { properties: object } } };
  };
  const keys = Object.keys(spec.components.schemas.TenantSettingsOverride.properties);
  return {
    // The values are placeholders: a save is judged on which members survive.
    ...Object.fromEntries(keys.map((k) => [k, false])),
    a_member_newer_than_this_console: "kept",
  };
}
