// Scenario: gRPC UserService/ValidateCredentials — the `grpc_admin` limiter
// family (SEC-079).
//
// Why this exists (run-5 J1c): `grpc_admin` had no scenario, so
// `rl_prod_check.py` could not check the one gRPC ceiling that is an absolute
// constant rather than a multiple of the authz base. That ceiling exists
// because this RPC performs an **Argon2id verification** — it is a CPU guard,
// and an unchecked CPU guard is the one you find out about in production.
//
// # What this cell measures
//
// One SUCCESSFUL credential check: the bench user's real password, asked by a
// service account that holds `users:validate_credentials` and nothing else
// (runner/seed.sh creates it). Argon2id verification dominates the cost; the
// rest is the authorization check, the user lookup, the lock re-check and one
// audit append. No session and no token is created for the user.
//
// An iteration succeeds only if the RPC says `valid: true`. The gRPC status
// alone proves nothing: a refused credential also answers OK.
//
// The password is correct, so no failed attempt accrues and the account lockout
// is never reached. The `grpc_admin` rate limit is: under rl=prod the calls
// over the ceiling answer RESOURCE_EXHAUSTED and count as throttled, which is
// what runner/rl_prod_check.py reads.
//
// # Earlier figures are NOT comparable
//
// Until 1.9.0 this scenario signed in as the bench user and sent a wrong
// password. Against a server that restricts the RPC to service accounts it
// measured the PERMISSION_DENIED refusal; before that restriction, a wrong
// password (and, once the account locked, the lockout path).
import grpc from 'k6/net/grpc';
import http from 'k6/http';
import { check, fail } from 'k6';
import { cfg, baseUrl, loadStages, thresholds, tlsOptions, grpcConnectParams, requireSeed } from './lib/config.js';
import { recordGrpcResult } from './lib/metrics.js';
import { jwtClaims } from './lib/auth.js';

const client = new grpc.Client();
client.load([__ENV.BENCH_PROTO_ROOT || '../proto'], 'axiam/v1/user.proto');

export const options = Object.assign(
  {
    scenarios: {
      admin: { executor: 'ramping-vus', startVUs: 0, stages: loadStages(), gracefulRampDown: '5s' },
    },
    thresholds: thresholds('bench_op_latency_ms'),
    summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  },
  tlsOptions(),
);

function validate(data) {
  return client.invoke(
    'axiam.v1.UserService/ValidateCredentials',
    { tenant_id: data.tenant_id, username_or_email: cfg.username, password: cfg.password },
    { metadata: { authorization: `Bearer ${data.access_token}` } },
  );
}

function isValid(res) {
  return !!(res && res.status === grpc.StatusOK && res.message && res.message.valid === true);
}

// A client_credentials token of the seeded validator service account. Not the
// shared adapter's request: that one asks for `openid`, which a service account
// may not.
function validatorToken() {
  const clientId = __ENV.BENCH_VALIDATOR_CLIENT_ID;
  const clientSecret = __ENV.BENCH_VALIDATOR_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    fail('BENCH_VALIDATOR_CLIENT_ID/SECRET are not set: re-run runner/seed.sh axiam and source its seed env');
  }
  const res = http.post(`${baseUrl()}/oauth2/token?tenant_id=${cfg.tenantId}`, {
    grant_type: 'client_credentials',
    client_id: clientId,
    client_secret: clientSecret,
  });
  if (res.status !== 200) fail(`validator client_credentials failed (status ${res.status}): re-seed`);
  return res.json().access_token;
}

export function setup() {
  requireSeed();
  const access_token = validatorToken();
  const data = { access_token, tenant_id: jwtClaims(access_token).tenant_id || cfg.tenantId };
  // Fail before the measured window if the fixture cannot produce `valid: true`.
  client.connect(cfg.grpcAddr, grpcConnectParams());
  const res = validate(data);
  client.close();
  if (!isValid(res)) {
    const valid = res && res.message ? res.message.valid : undefined;
    fail(`ValidateCredentials preflight failed (grpc status ${res && res.status}, valid=${valid}): re-seed`);
  }
  return data;
}

export default function (data) {
  if (__ITER === 0) {
    client.connect(cfg.grpcAddr, grpcConnectParams());
  }
  const start = Date.now();
  const res = validate(data);
  const ok = check(res, { 'credentials reported valid': isValid });
  recordGrpcResult(res, Date.now() - start, ok);
}
