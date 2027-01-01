import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * B-03: the console's nginx logged the whole request line and the `Referer`,
 * tokens included. `scripts/e2e-console-resolver-check.sh` drives a built image;
 * this is the check that needs none.
 */
const template = readFileSync(
  resolve(__dirname, "../../../docker/nginx.conf.template"),
  "utf8"
);
const directives = template.replace(/^\s*#.*$/gm, "");

describe("console nginx access log", () => {
  it("uses its own format, without query string or Referer", () => {
    const format = /log_format\s+axiam\s+([^;]*);/.exec(directives)?.[1] ?? "";
    expect(format).toContain("$axiam_log_path");
    expect(format).not.toMatch(
      /\$(request\b|request_uri|args|query_string|http_referer|is_args)/
    );
    expect(directives).toMatch(/access_log\s+\/var\/log\/nginx\/access\.log\s+axiam;/);
  });
});
