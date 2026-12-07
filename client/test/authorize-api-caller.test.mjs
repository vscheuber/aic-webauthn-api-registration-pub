// Offline tests for the Authorize API Caller custom node. The real node script runs in a vm sandbox with
// mocked tenant bindings (properties, requestHeaders, httpClient, nodeState, nodeInfo, logger, action).
// Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const nodeDir = path.resolve(here, '../../AuthorizeApiCaller');
const scriptFile = path.join(nodeDir, 'scripts/AuthorizeApiCaller.js');
const jsonFile = path.join(nodeDir, 'custom_nodes/AuthorizeApiCaller.json');
const script = fs.readFileSync(scriptFile, 'utf8');

const STATE_KEY = 'AuthorizeApiCaller_callerId';
const TOKEN = 'tok-0123456789';

// A Java list as the script engine hands it over: size() and get(i), no length.
const javaList = (items) => ({ size: () => items.length, get: (i) => items[i] });

/** Runs the node script once and reports what it did. */
function run({ props = {}, headers = {}, http = () => ({ status: 401, body: null }) } = {}) {
  const calls = [];
  const logs = [];
  const state = {};
  const goTo = [];
  const headerMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const sandbox = {
    properties: props,
    requestHeaders: {
      get: (name) => {
        const value = headerMap.get(String(name));
        return value === undefined ? null : javaList([value]);
      },
    },
    httpClient: {
      send: (url, options) => {
        calls.push({ url, options });
        const reply = http(url, options);
        return { get: () => ({ status: reply.status, json: () => reply.body, text: () => JSON.stringify(reply.body) }) };
      },
    },
    nodeState: { putShared: (key, value) => { state[key] = value; } },
    nodeInfo: { serviceName: () => 'designer-test', version: () => '1.0' },
    logger: { warn: (m) => logs.push(['warn', String(m)]), error: (m) => logs.push(['error', String(m)]) },
    action: { goTo: (o) => { goTo.push(o); } },
  };
  vm.createContext(sandbox);
  vm.runInContext(script, sandbox);
  return { goTo, calls, logs, state };
}

const callerHeaders = { host: 'tenant.example.com', authorization: `Bearer ${TOKEN}` };
const tokenInfoProps = (extra = {}) => ({ validationMode: 'TOKENINFO', allowedCallerIds: javaList(['sa-1']), ...extra });
const goodClaims = { sub: 'sa-1', realm: '/', scope: ['fr:idm:*', 'fr:am:*'] };
const tokenInfoReply = (body) => () => ({ status: 200, body });
const idmReply = (authenticationId, roles) => () => ({ status: 200, body: { authenticationId, authorization: { roles } } });

test('Token Info: accepted caller is Authorized, id stored, bearer sent through the token option', () => {
  const r = run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(r.goTo, ['Authorized']);
  assert.equal(r.state[STATE_KEY], 'sa-1');
  assert.equal(r.calls.length, 1);
  assert.equal(r.calls[0].url, 'https://tenant.example.com/am/oauth2/tokeninfo');
  assert.equal(r.calls[0].options.token, TOKEN);
  assert.equal(r.calls[0].options.headers.Authorization, undefined, 'the script must not set an Authorization header');
  assert.equal(r.calls[0].options.method, 'GET');
});

test('tenant host defaults to the Host header, and the property overrides it', () => {
  const fromHeader = run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.match(fromHeader.calls[0].url, /^https:\/\/tenant\.example\.com\//);
  const pinned = run({ props: tokenInfoProps({ tenantFqdn: ' pinned.example.org ' }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.match(pinned.calls[0].url, /^https:\/\/pinned\.example\.org\//);
});

test('an invalid tenant host is an Error and no call is made (header or property)', () => {
  for (const host of ['tenant.example.com:8443', 'evil.example.com/path', 'user@evil.example.com', 'https://tenant.example.com', 'ten ant.example.com', '-bad.example.com', 'REPLACE_WITH_TENANT_FQDN']) {
    const fromHeader = run({ props: tokenInfoProps(), headers: { ...callerHeaders, host }, http: tokenInfoReply(goodClaims) });
    assert.deepEqual(fromHeader.goTo, ['Error'], `Host header ${host}`);
    assert.equal(fromHeader.calls.length, 0);
    const fromProperty = run({ props: tokenInfoProps({ tenantFqdn: host }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
    assert.deepEqual(fromProperty.goTo, ['Error'], `property ${host}`);
    assert.equal(fromProperty.calls.length, 0);
  }
});

test('no Host header and no property is an Error', () => {
  const r = run({ props: tokenInfoProps(), headers: { authorization: `Bearer ${TOKEN}` }, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(r.goTo, ['Error']);
  assert.equal(r.calls.length, 0);
});

test('Token Info with an empty allow list is an Error before any call (nobody is allowed)', () => {
  const r = run({ props: { validationMode: 'TOKENINFO' }, headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(r.goTo, ['Error']);
  assert.equal(r.calls.length, 0);
  assert.ok(r.logs.some(([level, m]) => level === 'error' && /Allowed Caller IDs is empty/.test(m)));
});

test('an unknown Validation Mode is an Error', () => {
  const r = run({ props: tokenInfoProps({ validationMode: 'PEEK' }), headers: callerHeaders });
  assert.deepEqual(r.goTo, ['Error']);
  assert.equal(r.calls.length, 0);
});

test('Token Info: caller not on the allow list is Denied and the state key is cleared', () => {
  const r = run({ props: tokenInfoProps({ allowedCallerIds: javaList(['someone-else']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(r.goTo, ['Denied']);
  assert.equal(r.state[STATE_KEY], null);
  assert.ok(r.logs.some(([level, m]) => level === 'warn' && /caller denied: caller sa-1 is not in the allow list/.test(m)));
});

test('Token Info: allow list given as a JavaScript array works as well as a Java list', () => {
  const r = run({ props: tokenInfoProps({ allowedCallerIds: ['sa-1', 'sa-2'] }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(r.goTo, ['Authorized']);
});

// An ESV of type array in a list setting arrives as ONE entry holding the JSON text of the array (observed on a tenant).
test('an array ESV in Allowed Caller IDs (one entry of JSON text) is expanded', () => {
  const asEsv = (items) => javaList([JSON.stringify(items)]);
  const allowed = run({ props: tokenInfoProps({ allowedCallerIds: asEsv(['sa-0', 'sa-1']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(allowed.goTo, ['Authorized']);
  assert.equal(allowed.state[STATE_KEY], 'sa-1');
  const refused = run({ props: tokenInfoProps({ allowedCallerIds: asEsv(['sa-0', 'sa-2']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(refused.goTo, ['Denied']);
  const spaced = run({ props: tokenInfoProps({ allowedCallerIds: javaList(['["sa-0", "sa-1"]']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(spaced.goTo, ['Authorized'], 'spaces between the items must not matter');
});

test('an array ESV works in Required Scopes and in Accepted Roles', () => {
  const scopesOk = run({ props: tokenInfoProps({ requiredScopes: javaList(['["fr:idm:*","fr:am:*"]']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(scopesOk.goTo, ['Authorized']);
  const scopesMissing = run({ props: tokenInfoProps({ requiredScopes: javaList(['["fr:idm:*","scope-a","scope-b"]']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(scopesMissing.goTo, ['Denied']);
  assert.ok(scopesMissing.logs.some(([, m]) => /lacks scope scope-a, scope-b/.test(m)), 'every item is checked on its own');
  const rolesOk = run({ props: { validationMode: 'IDM', acceptedRoles: javaList(['["internal/role/other","internal/role/openidm-svcacct"]']) }, headers: callerHeaders, http: idmReply('sa-1', ['internal/role/openidm-svcacct']) });
  assert.deepEqual(rolesOk.goTo, ['Authorized']);
  const rolesMissing = run({ props: { validationMode: 'IDM', acceptedRoles: javaList(['["internal/role/other"]']) }, headers: callerHeaders, http: idmReply('sa-1', ['internal/role/openidm-svcacct']) });
  assert.deepEqual(rolesMissing.goTo, ['Denied']);
});

test('plain entries and array entries can be mixed; text that is not a JSON array stays literal', () => {
  const mixed = run({ props: tokenInfoProps({ allowedCallerIds: javaList(['sa-9', '["sa-1"]']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(mixed.goTo, ['Authorized']);
  for (const literal of ['[sa-1]', '["sa-1"', 'sa-1]', '{"sa-1":true}', '"sa-1"']) {
    const r = run({ props: tokenInfoProps({ allowedCallerIds: javaList([literal]) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
    assert.deepEqual(r.goTo, ['Denied'], `${literal} is not an id`);
  }
  const numeric = run({ props: tokenInfoProps({ allowedCallerIds: javaList(['[123,"  sa-1  ",""]']) }), headers: callerHeaders, http: tokenInfoReply({ ...goodClaims, sub: '123' }) });
  assert.deepEqual(numeric.goTo, ['Authorized'], 'numbers become strings, items are trimmed, empty items are dropped');
});

test('an empty array ESV leaves the allow list empty (Error), an array with a non-string item is an Error', () => {
  const empty = run({ props: tokenInfoProps({ allowedCallerIds: javaList(['[]']) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(empty.goTo, ['Error']);
  assert.equal(empty.calls.length, 0);
  assert.ok(empty.logs.some(([level, m]) => level === 'error' && /Allowed Caller IDs is empty/.test(m)));
  for (const bad of ['["sa-1",{"a":1}]', '["sa-1",null]', '["sa-1",["sa-2"]]', '["sa-1",true]']) {
    const r = run({ props: tokenInfoProps({ requiredScopes: javaList([bad]) }), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
    assert.deepEqual(r.goTo, ['Error'], bad);
    assert.equal(r.calls.length, 0, 'no call is made with a misconfigured list');
    assert.ok(r.logs.some(([level, m]) => level === 'error' && /not a string/.test(m)));
  }
});

test('Token Info: realm must match, * accepts any realm, default is the root realm', () => {
  const sub = { ...goodClaims, realm: '/alpha' };
  assert.deepEqual(run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply(sub) }).goTo, ['Denied']);
  assert.deepEqual(run({ props: tokenInfoProps({ requiredRealm: '/alpha' }), headers: callerHeaders, http: tokenInfoReply(sub) }).goTo, ['Authorized']);
  assert.deepEqual(run({ props: tokenInfoProps({ requiredRealm: '*' }), headers: callerHeaders, http: tokenInfoReply(sub) }).goTo, ['Authorized']);
  assert.deepEqual(run({ props: tokenInfoProps({ requiredRealm: '  ' }), headers: callerHeaders, http: tokenInfoReply(sub) }).goTo, ['Denied'], 'blank falls back to the root realm');
});

test('Token Info: every required scope must be present, scope claim may be a string', () => {
  const need = (scopes) => tokenInfoProps({ requiredScopes: javaList(scopes) });
  assert.deepEqual(run({ props: need(['fr:idm:*']), headers: callerHeaders, http: tokenInfoReply(goodClaims) }).goTo, ['Authorized']);
  assert.deepEqual(run({ props: need(['fr:idm:*', 'fr:other']), headers: callerHeaders, http: tokenInfoReply(goodClaims) }).goTo, ['Denied']);
  assert.deepEqual(run({ props: need(['fr:idm:*']), headers: callerHeaders, http: tokenInfoReply({ ...goodClaims, scope: 'fr:idm:* fr:am:*' }) }).goTo, ['Authorized']);
});

test('Token Info: a rejected token (HTTP 401) is Denied, a claim set without subject is Denied', () => {
  assert.deepEqual(run({ props: tokenInfoProps(), headers: callerHeaders }).goTo, ['Denied']);
  assert.deepEqual(run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply({ realm: '/' }) }).goTo, ['Denied']);
});

test('no token is Denied without a call; a bare token is accepted; other schemes are not', () => {
  const none = run({ props: tokenInfoProps(), headers: { host: 'tenant.example.com' } });
  assert.deepEqual(none.goTo, ['Denied']);
  assert.equal(none.calls.length, 0);
  const basic = run({ props: tokenInfoProps(), headers: { host: 'tenant.example.com', authorization: 'Basic dXNlcjpwYXNz' } });
  assert.deepEqual(basic.goTo, ['Denied']);
  assert.equal(basic.calls.length, 0);
  const bare = run({ props: tokenInfoProps(), headers: { host: 'tenant.example.com', authorization: TOKEN }, http: tokenInfoReply(goodClaims) });
  assert.deepEqual(bare.goTo, ['Authorized']);
  assert.equal(bare.calls[0].options.token, TOKEN);
});

test('a custom Authorization Header Name is honoured', () => {
  const r = run({
    props: tokenInfoProps({ authorizationHeaderName: 'X-Provisioning-Token' }),
    headers: { host: 'tenant.example.com', 'x-provisioning-token': TOKEN },
    http: tokenInfoReply(goodClaims),
  });
  assert.deepEqual(r.goTo, ['Authorized']);
});

test('Login Info: caller holding a default role is Authorized, anonymous is Denied', () => {
  const props = { validationMode: 'IDM' };
  const ok = run({ props, headers: callerHeaders, http: idmReply('sa-1', ['internal/role/openidm-authorized', 'internal/role/openidm-svcacct']) });
  assert.deepEqual(ok.goTo, ['Authorized']);
  assert.equal(ok.state[STATE_KEY], 'sa-1');
  assert.equal(ok.calls[0].url, 'https://tenant.example.com/openidm/info/login');
  assert.equal(ok.calls[0].options.token, TOKEN);
  const admin = run({ props, headers: callerHeaders, http: idmReply('admin', ['internal/role/openidm-admin']) });
  assert.deepEqual(admin.goTo, ['Authorized']);
  // What IDM reported for a tenant administrator's browser-login token on a development tenant: this role only.
  // It is not a default role: the caller is Denied until Accept Tenant Administrators is switched on.
  const tenantAdmin = run({ props, headers: callerHeaders, http: idmReply('admin-user-id', ['tenant-admins']) });
  assert.deepEqual(tenantAdmin.goTo, ['Denied']);
  const anonymous = run({ props, headers: callerHeaders, http: idmReply('anonymous', ['internal/role/openidm-reg']) });
  assert.deepEqual(anonymous.goTo, ['Denied']);
  const everyUser = run({ props, headers: callerHeaders, http: idmReply('someone', ['internal/role/openidm-authorized']) });
  assert.deepEqual(everyUser.goTo, ['Denied'], 'openidm-authorized proves nothing');
});

test('Login Info: configured roles replace the defaults, the allow list is enforced when set', () => {
  const reply = idmReply('sa-1', ['internal/role/custom']);
  assert.deepEqual(run({ props: { validationMode: 'IDM' }, headers: callerHeaders, http: reply }).goTo, ['Denied']);
  assert.deepEqual(run({ props: { validationMode: 'IDM', acceptedRoles: javaList(['internal/role/custom']) }, headers: callerHeaders, http: reply }).goTo, ['Authorized']);
  const listed = { validationMode: 'IDM', acceptedRoles: javaList(['internal/role/custom']), allowedCallerIds: javaList(['other']) };
  assert.deepEqual(run({ props: listed, headers: callerHeaders, http: reply }).goTo, ['Denied']);
  const empty = { validationMode: 'IDM', acceptedRoles: javaList([]) };
  assert.deepEqual(run({ props: empty, headers: callerHeaders, http: idmReply('sa-1', ['internal/role/openidm-svcacct']) }).goTo, ['Authorized'], 'an empty list falls back to the defaults');
});

test('Login Info: a tenant administrator passes only when the option is on AND the caller is listed', () => {
  const adminReply = idmReply('admin-id', ['tenant-admins']);
  const logOf = (r) => r.logs.map(([, m]) => m).join('\n');
  // Option off (default): the role is not accepted at all.
  const off = run({ props: { validationMode: 'IDM', allowedCallerIds: javaList(['admin-id']) }, headers: callerHeaders, http: adminReply });
  assert.deepEqual(off.goTo, ['Denied']);
  assert.match(logOf(off), /holds none of internal\/role\/openidm-svcacct, internal\/role\/openidm-admin \(IDM reported: tenant-admins\)/);
  // Option on, nobody listed: denied, the role alone never passes.
  const unlisted = run({ props: { validationMode: 'IDM', acceptTenantAdmins: true }, headers: callerHeaders, http: adminReply });
  assert.deepEqual(unlisted.goTo, ['Denied']);
  assert.match(logOf(unlisted), /holds only tenant administrator roles \(tenant-admins\).*list the caller in Allowed Caller IDs/);
  assert.equal(unlisted.state[STATE_KEY], null);
  // Option on, another caller listed: denied.
  const other = run({ props: { validationMode: 'IDM', acceptTenantAdmins: true, allowedCallerIds: javaList(['someone-else']) }, headers: callerHeaders, http: adminReply });
  assert.deepEqual(other.goTo, ['Denied']);
  assert.match(logOf(other), /not in the allow list/);
  // Option on and the administrator listed: authorized, id stored, role added to the (default) list.
  const listed = run({ props: { validationMode: 'IDM', acceptTenantAdmins: true, allowedCallerIds: javaList(['admin-id']) }, headers: callerHeaders, http: adminReply });
  assert.deepEqual(listed.goTo, ['Authorized']);
  assert.equal(listed.state[STATE_KEY], 'admin-id');
  // The option adds to configured roles instead of replacing them.
  const custom = { validationMode: 'IDM', acceptTenantAdmins: true, acceptedRoles: javaList(['internal/role/custom']), allowedCallerIds: javaList(['admin-id', 'c-1']) };
  assert.deepEqual(run({ props: custom, headers: callerHeaders, http: adminReply }).goTo, ['Authorized']);
  assert.deepEqual(run({ props: custom, headers: callerHeaders, http: idmReply('c-1', ['internal/role/custom']) }).goTo, ['Authorized']);
});

test('Login Info: the tenant administrator roles are never a blanket pass, however they got into Accepted Roles', () => {
  for (const role of ['tenant-admins', 'super-admins']) {
    const adminReply = idmReply('admin-id', [role]);
    const typedIn = { validationMode: 'IDM', acceptedRoles: javaList([role]) };
    assert.deepEqual(run({ props: typedIn, headers: callerHeaders, http: adminReply }).goTo, ['Denied'], `${role}: empty allow list`);
    assert.deepEqual(run({ props: { ...typedIn, allowedCallerIds: javaList(['admin-id']) }, headers: callerHeaders, http: adminReply }).goTo, ['Authorized'], `${role}: listed`);
  }
  // A caller that also holds a role which passes by role alone keeps passing with an empty allow list.
  const both = run({ props: { validationMode: 'IDM', acceptTenantAdmins: true }, headers: callerHeaders, http: idmReply('sa-1', ['tenant-admins', 'internal/role/openidm-svcacct']) });
  assert.deepEqual(both.goTo, ['Authorized']);
  assert.equal(both.state[STATE_KEY], 'sa-1');
  // Holding both administrator roles is still only an administrator: it has to be listed.
  const twoAdminRoles = idmReply('admin-id', ['tenant-admins', 'super-admins']);
  assert.deepEqual(run({ props: { validationMode: 'IDM', acceptTenantAdmins: true }, headers: callerHeaders, http: twoAdminRoles }).goTo, ['Denied']);
});

test('Login Info: super administrators work like tenant administrators, tenant auditors never pass', () => {
  const superReply = idmReply('super-id', ['super-admins']);
  const on = (extra = {}) => ({ validationMode: 'IDM', acceptTenantAdmins: true, ...extra });
  assert.deepEqual(run({ props: { validationMode: 'IDM', allowedCallerIds: javaList(['super-id']) }, headers: callerHeaders, http: superReply }).goTo, ['Denied'], 'option off');
  assert.deepEqual(run({ props: on(), headers: callerHeaders, http: superReply }).goTo, ['Denied'], 'option on, nobody listed');
  const listed = run({ props: on({ allowedCallerIds: javaList(['super-id']) }), headers: callerHeaders, http: superReply });
  assert.deepEqual(listed.goTo, ['Authorized']);
  assert.equal(listed.state[STATE_KEY], 'super-id');
  // Auditors have read-only access: not accepted even with the option on and the caller listed.
  const auditor = run({ props: on({ allowedCallerIds: javaList(['audit-id']) }), headers: callerHeaders, http: idmReply('audit-id', ['tenant-auditors']) });
  assert.deepEqual(auditor.goTo, ['Denied']);
  assert.match(auditor.logs.map(([, m]) => m).join('\n'), /holds none of .*\(IDM reported: tenant-auditors\)/);
});

test('Accept Tenant Administrators fails closed: only true or "true" switch it on, and Token Info ignores it', () => {
  const adminReply = idmReply('admin-id', ['tenant-admins']);
  const outcome = (value) => run({ props: { validationMode: 'IDM', acceptTenantAdmins: value, allowedCallerIds: javaList(['admin-id']) }, headers: callerHeaders, http: adminReply }).goTo[0];
  for (const on of [true, 'true', ' TRUE ']) assert.equal(outcome(on), 'Authorized', `${JSON.stringify(on)} is on`);
  for (const off of [false, 'false', '', null, undefined, 0, 'yes', 1]) assert.equal(outcome(off), 'Denied', `${JSON.stringify(off)} is off`);
  // Token Info: the option changes nothing, the allow list decides.
  const ti = (extra) => run({ props: tokenInfoProps(extra), headers: callerHeaders, http: tokenInfoReply({ sub: 'admin-id', realm: '/', scope: [] }) }).goTo[0];
  assert.equal(ti({ acceptTenantAdmins: true }), 'Denied');
  assert.equal(ti({ acceptTenantAdmins: true, allowedCallerIds: javaList(['admin-id']) }), 'Authorized');
});

test('Login Info: Required Scopes makes no sense and is an Error, not silently ignored', () => {
  const r = run({ props: { validationMode: 'IDM', requiredScopes: javaList(['fr:idm:*']) }, headers: callerHeaders });
  assert.deepEqual(r.goTo, ['Error']);
  assert.equal(r.calls.length, 0);
});

test('a failing HTTP call is an Error', () => {
  const r = run({ props: tokenInfoProps(), headers: callerHeaders, http: () => { throw new Error('connection refused'); } });
  assert.deepEqual(r.goTo, ['Error']);
  assert.ok(r.logs.some(([level, m]) => level === 'error' && /connection refused/.test(m)));
});

test('exactly one outcome per run, and the token is never logged', () => {
  const scenarios = [
    run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply(goodClaims) }),
    run({ props: tokenInfoProps(), headers: callerHeaders }),
    run({ props: tokenInfoProps(), headers: { ...callerHeaders, host: 'bad host' } }),
    run({ props: tokenInfoProps(), headers: callerHeaders, http: () => { throw new Error('boom'); } }),
  ];
  for (const r of scenarios) {
    assert.equal(r.goTo.length, 1);
    assert.ok(!r.logs.some(([, m]) => m.includes(TOKEN)), 'the token must not appear in a log line');
  }
});

test('the authorized log line names the caller, the mode and the host', () => {
  const r = run({ props: tokenInfoProps(), headers: callerHeaders, http: tokenInfoReply(goodClaims) });
  assert.ok(r.logs.some(([level, m]) => level === 'warn' && /caller authorized: sa-1 \(TOKENINFO at tenant\.example\.com\)/.test(m)));
});

// ---- the script and the Node Designer JSON must agree ----

const customNode = JSON.parse(fs.readFileSync(jsonFile, 'utf8'));
const [nodeTypeId, nodeType] = Object.entries(customNode.nodeTypes)[0];

test('JSON: script field equals the script file (run `node tools/sync-custom-node.mjs` after editing the script)', () => {
  assert.equal(nodeType.script, script);
});

test('JSON: identity, schema and outcomes follow the library conventions', () => {
  assert.equal(customNode.meta.resourceVersion, '1.0');
  assert.match(nodeTypeId, /^[0-9a-f]{32}-1$/);
  assert.equal(nodeType.serviceName, nodeTypeId.replace(/-1$/, ''));
  assert.equal(nodeType.errorOutcome, false);
  assert.ok(!nodeType.outcomes.includes('Continue'));
  const outcomesInScript = [...script.matchAll(/^\s*(\w+):\s*"([^"]+)"/gm)]
    .filter(([, key]) => ['AUTHORIZED', 'DENIED', 'ERROR'].includes(key))
    .map(([, , value]) => value);
  assert.deepEqual([...nodeType.outcomes].sort(), [...outcomesInScript].sort());
  for (const outcome of nodeType.outcomes) {
    assert.match(script, new RegExp(`outcome = NodeOutcome\\.${outcome.toUpperCase()};`), `${outcome} is assigned`);
  }
});

test('JSON: properties match the properties the script reads, with typed defaults', () => {
  const read = [...script.matchAll(/properties\.([A-Za-z_]\w*)/g)].map(([, name]) => name);
  assert.deepEqual([...new Set(read)].sort(), Object.keys(nodeType.properties).sort());
  for (const [name, p] of Object.entries(nodeType.properties)) {
    assert.ok(p.title && p.description, `${name} has title and description`);
    assert.equal(p.type, name === 'acceptTenantAdmins' ? 'BOOLEAN' : 'STRING');
    if (p.type === 'BOOLEAN') {
      assert.equal(p.defaultValue, false, `${name} is off by default`);
      assert.equal(p.multivalued, false);
    } else if (p.multivalued && p.defaultValue !== undefined) {
      assert.ok(Array.isArray(p.defaultValue) && p.defaultValue.every((v) => typeof v === 'string'), `${name} default is a string list`);
    } else if (p.defaultValue !== undefined) {
      assert.equal(typeof p.defaultValue, 'string', `${name} default is a string`);
    }
    if (p.options) {
      assert.ok(Object.keys(p.options).every((k) => /^[A-Z0-9_]+$/.test(k)), `${name} option keys are CONSTANT_CASE`);
      assert.ok(Object.values(p.options).every((v) => typeof v === 'string' && v.length > 0), `${name} option labels`);
      assert.ok(p.defaultValue in p.options, `${name} default is an option key`);
    }
  }
});

test('JSON: defaults in the script equal the defaults in the JSON', () => {
  const p = nodeType.properties;
  assert.equal(p.validationMode.defaultValue, 'TOKENINFO');
  assert.equal(p.requiredRealm.defaultValue, '/');
  assert.equal(p.authorizationHeaderName.defaultValue, 'authorization');
  assert.deepEqual(p.acceptedRoles.defaultValue, ['internal/role/openidm-svcacct', 'internal/role/openidm-admin']);
  assert.equal(p.acceptTenantAdmins.defaultValue, false, 'tenant administrators are off by default');
  assert.match(script, /VALIDATION_MODE: "TOKENINFO"/);
  assert.match(script, /REQUIRED_REALM: "\/"/);
  assert.match(script, /AUTHORIZATION_HEADER_NAME: "authorization"/);
  assert.match(script, /ACCEPTED_ROLES: \["internal\/role\/openidm-svcacct", "internal\/role\/openidm-admin"\]/);
});

test('script is ES5 as the Node Designer runtime of the library expects', () => {
  const code = script.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(code, /=>/, 'no arrow functions');
  assert.doesNotMatch(code, /\b(let|const)\b/, 'no let/const');
  assert.doesNotMatch(code, /\bfor\s*\([^)]*\bof\b/, 'no for...of');
  assert.doesNotMatch(code, /\.\.\.[A-Za-z_\[({]/, 'no spread');
  assert.doesNotMatch(code, /nodeState\.getShared/, 'no getShared');
});

// ---- the shipped journey export must use the node and fail closed ----

const journey = JSON.parse(fs.readFileSync(path.resolve(here, '../../journey_exports/WebAuthnProvisioning.json'), 'utf8'));

test('journey export: entry node is the custom node, Denied and Error both lead to the failure branch', () => {
  const type = `designer-${nodeType.serviceName}`;
  const entryId = journey.tree.entryNodeId;
  const treeNode = journey.tree.nodes[entryId];
  assert.equal(treeNode.nodeType, type);
  assert.deepEqual(Object.keys(treeNode.connections).sort(), [...nodeType.outcomes].sort());
  const failureTargets = [treeNode.connections.Denied, treeNode.connections.Error];
  assert.equal(failureTargets[0], failureTargets[1], 'Denied and Error share one target');
  assert.ok(!(failureTargets[0] in journey.tree.nodes), 'that target is the failure end of the journey, not a processing node');
  assert.notEqual(treeNode.connections.Authorized, failureTargets[0]);
  const record = journey.nodes[entryId];
  assert.equal(record._type._id, type);
  assert.deepEqual(record._outcomes.map((o) => o.id).sort(), [...nodeType.outcomes].sort());
  assert.deepEqual(Object.keys(journey.scripts), [], 'the old scripted decision script is gone');
  assert.ok(!Object.values(journey.nodes).some((n) => n._type._id === 'ScriptedDecisionNode'));
});

test('journey export: shipped settings deny everyone until Allowed Caller IDs is filled in, and pin no host', () => {
  const record = journey.nodes[journey.tree.entryNodeId];
  assert.deepEqual(record.allowedCallerIds, []);
  assert.equal(record.tenantFqdn, undefined);
  assert.equal(record.validationMode, 'TOKENINFO');
  assert.equal(record.acceptTenantAdmins, false);
  for (const role of ['tenant-admins', 'super-admins', 'tenant-auditors']) {
    assert.ok(!record.acceptedRoles.includes(role), `the shipped settings do not list ${role}`);
  }
  for (const name of Object.keys(record).filter((k) => k in nodeType.properties)) {
    assert.ok(name in nodeType.properties, `${name} is a setting of the node`);
  }
  assert.equal(journey.tree.noSession, true, 'a successful registration must not create a session');
});

// AIC resolves ESV placeholders in the whole stored script, comments included, and AM does not start when one of
// them cannot be resolved (this took a tenant down once: a placeholder was written into a comment of the script).
test('the script and the Node Designer export contain no ESV placeholder syntax, not even in a comment', () => {
  const exportText = fs.readFileSync(jsonFile, 'utf8');
  for (const [name, text] of [['script', script], ['Node Designer export', exportText]]) {
    assert.equal(text.includes('&{'), false, `${name} must not contain the placeholder syntax`);
  }
  const journey = fs.readFileSync(path.join(nodeDir, 'journey_exports/../../journey_exports/WebAuthnProvisioning.json'), 'utf8');
  assert.equal(journey.includes('&{'), false, 'the shipped journey export must not contain a placeholder either');
});
