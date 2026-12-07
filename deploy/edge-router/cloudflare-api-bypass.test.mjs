import assert from "node:assert/strict";
import {
  apiHotPathExpression,
  bypassRule,
} from "./cloudflare-api-bypass.mjs";

// Default: exactly the rule in production today, so a routine --apply is a no-op.
const expression = apiHotPathExpression();
const MAIN_EXPRESSION =
  '(http.host eq "api.cathedral.computer" and (' +
  'starts_with(http.request.uri.path, "/health") or ' +
  'http.request.uri.path eq "/.well-known/cathedral-jwks.json" or ' +
  'starts_with(http.request.uri.path, "/v1/synthetic-boolean/") or ' +
  'starts_with(http.request.uri.path, "/v1/agents/submit") or ' +
  'starts_with(http.request.uri.path, "/v1/leaderboard/") or ' +
  'starts_with(http.request.uri.path, "/v1/validator/weights/next") or ' +
  'starts_with(http.request.uri.path, "/api/cathedral/v1/synthetic-boolean/") or ' +
  'starts_with(http.request.uri.path, "/api/cathedral/v1/agents/submit") or ' +
  'starts_with(http.request.uri.path, "/api/cathedral/v1/leaderboard/") or ' +
  'starts_with(http.request.uri.path, "/api/cathedral/v1/validator/weights/next")' +
  '))';
assert.equal(expression, MAIN_EXPRESSION);
assert.doesNotMatch(expression, /http\.request\.method/);
assert.doesNotMatch(expression, /starts_with\(http\.request\.uri\.path, "\/api\/cathedral\/v1\/"\)/);

// Opt in (--waf-on-writes): read methods only, submit paths leave the skip.
const strict = apiHotPathExpression(undefined, { wafOnWrites: true });
assert.match(strict, /http\.host eq "api\.cathedral\.computer"/);
assert.match(strict, /http\.request\.method in \{"GET" "HEAD" "OPTIONS"\}/);
assert.match(strict, /starts_with\(http\.request\.uri\.path, "\/v1\/synthetic-boolean\/"\)/);
assert.match(strict, /starts_with\(http\.request\.uri\.path, "\/api\/cathedral\/v1\/synthetic-boolean\/"\)/);
assert.match(strict, /starts_with\(http\.request\.uri\.path, "\/v1\/validator\/weights\/next"\)/);
assert.doesNotMatch(strict, /\/v1\/agents\/submit/);
assert.doesNotMatch(strict, /\/api\/cathedral\/v1\/agents\/submit/);
assert.doesNotMatch(strict, /starts_with\(http\.request\.uri\.path, "\/api\/cathedral\/v1\/"\)/);

for (const [rule, expr] of [
  [bypassRule(), expression],
  [bypassRule(undefined, { wafOnWrites: true }), strict],
]) {
  assert.equal(rule.description, "Cathedral API edge hot-path bypass");
  assert.equal(rule.action, "skip");
  assert.equal(rule.enabled, true);
  assert.deepEqual(rule.action_parameters.phases, [
    "http_ratelimit",
    "http_request_firewall_managed",
  ]);
  assert.ok(rule.action_parameters.products.includes("rateLimit"));
  assert.ok(rule.action_parameters.products.includes("waf"));
  assert.equal(rule.expression, expr);
}

console.log("cloudflare-api-bypass tests passed");
