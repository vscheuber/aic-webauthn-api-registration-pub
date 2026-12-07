# WebAuthn Provisioning

## Description

Registers a WebAuthn security key (for example a YubiKey) for a user **through an API call**, without the user going through the sign-in UI. A provisioning system calls a journey with a service account token and a user name, an authenticator creates the credential, and the journey stores the key in the user's profile exactly as a browser registration would.

> **Reference implementation.** This repository is provided as is under the MIT license (see [LICENSE](LICENSE)). It is not part of the PingOne Advanced Identity Cloud product and is not covered by Ping Identity product support. Try it in a non-production environment first and review `docs/SECURITY.md` before you use it for real users.

The folder contains:

| Path | What it is |
| --- | --- |
| `journey_exports/WebAuthnProvisioning.json` | The journey (Frodo/AIC export): Authorize API Caller, Username, Identify Existing User, WebAuthn Registration. No password step, no session. |
| `AuthorizeApiCaller/` | The **Authorize API Caller** custom node (a Node Designer node): decides whether the API caller may register keys. Its own `README.md` lists every setting. `custom_nodes/AuthorizeApiCaller.json` is the Node Designer export to import, `scripts/AuthorizeApiCaller.js` its script. |
| `client/` | Reference client (Node 18+, no dependencies): `register`, `begin` and `complete` commands, a software authenticator for tests, and an adapter for python-fido2 (Yubico). |
| `docs/SECURITY.md` | Realistic options for authenticating the caller, and a hardening checklist. **Read before installing.** |
| `docs/TESTING.md` | Step by step test run with a real security key (first time, repeat runs, troubleshooting). |

Why a journey and not a write to the user profile: AIC verifies the registration (challenge, origin, RP ID, attestation) and derives the stored device profile itself. The profile format is internal to AIC and can change, so this solution never writes it directly.

## How it works

```
Provisioning system                          AIC (journey WebAuthnProvisioning)
-------------------                          ----------------------------------
1  POST /authenticate  + Authorization: Bearer <token>
                                             Authorize API Caller: AM's tokeninfo endpoint validates the token,
                                             the subject must be on the allow list  --> else 401
                     <-- NameCallback
2  POST  user name   -->                     Identify Existing User
                     <-- MetadataCallback (challenge, RP, user, key parameters)
                         HiddenValueCallback "webAuthnOutcome"
3  authenticator creates the credential
   (any FIDO client: python-fido2, libfido2, a software authenticator)
4  POST  webAuthnOutcome  -->                WebAuthn Registration node verifies and stores the key
                     <-- {"successUrl": ..., "realm": ...}      (no session is created)
```

The same sequence in plain REST, for any language. The endpoint is `https://<tenant-host>/am/json/realms/root/realms/<realm>/authenticate?authIndexType=service&authIndexValue=WebAuthnProvisioning` with headers `Content-Type: application/json`, `Accept-API-Version: resource=2.1, protocol=1.0` and `Origin: https://<tenant-host>`:

1. `POST {}` with header `Authorization: Bearer <access token>`. Response: `{"authId": "...", "callbacks": [{"type": "NameCallback", ...}]}`. A refused caller gets `401 {"message": "Login failure"}`.
2. Put the user name into the NameCallback's `input[0].value` and `POST` the whole object back. Response: a `MetadataCallback` (`output[0].value` holds the registration data) and a `HiddenValueCallback` whose `id` is `webAuthnOutcome`.
3. Turn the registration data into standard WebAuthn creation options (the client's `lib/convert.mjs` shows how: the callback has structured fields such as `_pubKeyCredParams` and `_authenticatorSelection`, `challenge` is base64, `userId` is used as the user handle, an empty `_relyingPartyId` means the tenant host). Let an authenticator create the credential.
4. Put `clientDataJSON::<attestationObject as comma separated signed bytes>::<credential id, base64url>` into the HiddenValueCallback's `input[0].value`. When the callback data says `supportsJsonResponse: true`, wrap it: `{"authenticatorAttachment": "cross-platform", "legacyData": "<that string>"}`. `POST` the whole object back. Success is `{"successUrl": ..., "realm": ...}`.

## Requirements

- **Platform:** PingOne Advanced Identity Cloud. The caller check is a Node Designer custom node that runs on the Next-Gen scripting engine, so the journey as shipped does not apply to a self-managed PingAM deployment without changes.
- **Tenant access:** an administrator who can import custom nodes and journeys (Node Designer and the journey editor in the admin console, or the Frodo CLI). The journey export is for the `alpha` realm and uses the `managed/alpha_user` identity resource; if your realm's user object is a different one, adjust `identityResource` in the journey. The journey uses the standard WebAuthn Registration node.
- **A caller identity:** an AIC service account whose id goes into **Allowed Caller IDs**. Create it as described in [Service accounts](https://docs.pingidentity.com/pingoneaic/tenants/service-accounts.html) (tenant administrators only, once per environment). Download the private key when it is shown, because it is not shown again. The client asks for the scope `fr:idm:*` by default (`AIC_SA_SCOPE` changes it); a token's scope must be the same as, or a subset of, the scopes assigned to the service account.
- **Workstation for the client:** Node.js 18 or newer (the client has no packages to install). Python 3.10 or newer with python-fido2 is needed only for a physical security key, see `docs/TESTING.md`. The Frodo CLI is optional.
- **For tests:** a dedicated test user in the target realm, and a FIDO2 security key only for the real-key test.
- **Not included:** the sign-in side. A journey that authenticates a user with the registered key (the WebAuthn Authentication node, with the same relying party ID) is part of your own tenant configuration.

## Installation

1. Import the **Authorize API Caller** node type first, then the journey, which refers to the node type. From the repository root, with the Frodo CLI (`<tenant>` is the tenant host name or a saved Frodo connection; `alpha` is the realm, and the default for Identity Cloud tenants; options as in the `--help` of Frodo 5.x, check `frodo node import --help` and `frodo journey import --help` for your version):

   ```
   frodo node import --all -f AuthorizeApiCaller/custom_nodes/AuthorizeApiCaller.json <tenant> alpha
   frodo journey import -i WebAuthnProvisioning -f journey_exports/WebAuthnProvisioning.json <tenant> alpha
   ```

   Without Frodo, use the admin console: import `AuthorizeApiCaller.json` in the Node Designer and `WebAuthnProvisioning.json` on the Journeys page. Import the node type first: the journey refers to it.
2. Open the node **Authorize API Caller** in the journey and fill in **Allowed Caller IDs** (step 3). Until you do, the node ends in its Error outcome and the journey refuses every call. Leave **Tenant Host Name** empty to validate the token at the host the request arrived on (this follows custom domain aliases of the tenant), or set it to pin the host; see `AuthorizeApiCaller/README.md`, "Notes".
3. Decide who may call it, see `docs/SECURITY.md`. Find your caller's values with the helper: `cd client && AIC_ACCESS_TOKEN=<token> node tools/inspect-token.mjs --host <tenant-host>` (or with `AIC_SA_ID` and `AIC_SA_JWK`). It prints what the tenant reports about that token (never the token itself). Put the `sub` into **Allowed Caller IDs**. With the default Token Info validation the list is required.
4. Review the node settings of **Register Security Key** (table below), in particular the relying party ID before you issue keys.
5. Run the client's offline tests (`cd client && npm test`), then try the journey with a throw-away user and the software authenticator (see the client section).

### Authorize API Caller settings

The node's settings (`AuthorizeApiCaller/README.md` has the full table, outcomes and examples):

| Setting | Default | Meaning |
| --- | --- | --- |
| Tenant Host Name | empty | Host that validates the token. Empty means the host of the request (the `Host` header); the value must be a plain host name either way. |
| Validation Mode | Token Info (AM) | `TOKENINFO`: AM's `/am/oauth2/tokeninfo`. `IDM`: IDM's `/openidm/info/login`. |
| Allowed Caller IDs | empty | Caller ids that may use the journey: the token's `sub` (Token Info) or IDM's `authenticationId` (Login Info). **Required for Token Info** (empty is an Error), optional for Login Info, except that a tenant administrator must always be listed. |
| Required Realm | `/` | Token Info only: realm the token must come from. Service account and admin tokens are root realm tokens. `*` accepts any realm. |
| Required Scopes | empty | Token Info only: scopes the token must carry. Use it to require a scope only your provisioning account has. |
| Accepted Roles | `internal/role/openidm-svcacct`, `internal/role/openidm-admin` | Login Info only: the caller must hold one of these roles. A service account reports `openidm-svcacct`. The tenant administrator roles `tenant-admins` and `super-admins` never pass by role alone (see the next setting). |
| Accept Tenant Administrators | off | Login Info only: also accept callers that IDM reports with a tenant administrator role, `tenant-admins` or `super-admins` (tenant auditors, `tenant-auditors`, are never accepted). A tenant administrator's browser-login token reported only `tenant-admins` in the test. Administrators can invite further administrators, so such a caller must also be named in Allowed Caller IDs (with an empty list a tenant administrator is Denied). Token Info needs no option: list the administrator's `sub`. |
| Authorization Header Name | `authorization` | Header that carries `Bearer <token>`. A different name works if your caller cannot set `Authorization`. |

The node never reads the token's claims itself (service account tokens are encrypted). It makes an API call with the token and lets the server that issued it validate it. A denial logs the claims the server reported (subject, realm, scopes, or roles), never the token, so a wrong setting is easy to correct. The node's outcomes are Authorized, Denied and Error; the journey connects Denied **and** Error to the failure branch, so a misconfiguration fails closed.

### Node settings (journey node **Register Security Key**)

| Setting | Sample value | Change it when |
| --- | --- | --- |
| Relying party identifier | empty (tenant domain) | You use a custom domain: set it explicitly **before** issuing keys, credentials are bound to it. |
| Relying party name | `Example Company` | Always: it can be shown by the authenticator. |
| Authenticator attachment | `CROSS_PLATFORM` | You also want platform authenticators. |
| User verification | `PREFERRED` | You want the PIN enforced: `REQUIRED` (the key must have a PIN). |
| Preferred mode of attestation | `NONE` | You want the key to present an attestation statement: `DIRECT`. The trust store settings are described in the product documentation of the WebAuthn Registration node. |
| Limit registrations (excludeCredentials) | on | The same key must not be registered twice. Kept on: the client passes the existing credentials to the authenticator. |
| Maximum saved devices | `0` (no limit) | You want a cap per user. |
| Generate recovery codes | off | You want codes handed out as well. |
| Origin domains | empty | Optional: the tenant URL. Empty means "the origin of the incoming request". See `docs/SECURITY.md`. |
| Trust store alias, Enforce revocation check, FIDO certification level | `trustalias`, off, `Off` | You want attestation checked against a trust store: see the product documentation of the WebAuthn Registration node. The certification level also needs the *WebAuthn Verification* realm service. |
| Store data in transient state | off | A script in the journey must read the attestation type or the AAGUID: the node then writes `webauthnAttestationType` and `webauthnDeviceAaguid` (and `webauthnData`) to transient state. Not tested here. |

### Journey settings

- `noSession: true`. **Do not turn this off.** Without it a successful registration hands out a full session for the target user.
- Duration. The journey lives for the default 5 minutes (measured: a challenge submitted after 5.5 minutes fails with `Session has timed out`). For flows where the key is created much later, raise the journey's **Max duration** (`treeTimeout`, minutes) or add an Update Journey Timeout node. A longer duration also keeps the challenge, and the saved state of `begin`, usable for longer: set the smallest value you need.

## Reference client (`client/`)

Node 18+, no dependencies.

```
# Credentials: a ready token, or an AIC service account (the same JWT-bearer flow Frodo uses)
export AIC_ACCESS_TOKEN=<token>
#   or
export AIC_SA_ID=<service account id>  AIC_SA_JWK=@/path/to/service-account-jwk.json   # AIC_SA_SCOPE optional, default fr:idm:*

# One shot, with a test authenticator (no hardware): creates a software key and registers it
node webauthn-provision.mjs register --host <tenant-host> --user <username> --authenticator software

# One shot, with a security key attached to this machine (python-fido2, see the adapter header)
node webauthn-provision.mjs register --host <tenant-host> --user <username> \
     --authenticator "exec:python3 authenticators/python-fido2.py"

# Two steps, the key is created elsewhere (a provisioning service, another machine)
node webauthn-provision.mjs begin    --host <tenant-host> --user <username> --state-file state.json > options.json
#   ... a FIDO client turns options.json into a RegistrationResponseJSON (response.json) ...
node webauthn-provision.mjs complete --state-file state.json --response-file response.json
```

- `options.json` is `{"publicKey": <PublicKeyCredentialCreationOptionsJSON>, "origin": "https://<tenant-host>"}`; `response.json` is a standard `RegistrationResponseJSON` (`id`, `rawId`, `type`, `response.clientDataJSON`, `response.attestationObject`, base64url). Any FIDO tool that produces these works; nothing else is Ping specific.
- Exit codes: `0` done, `1` usage, `2` refused by the journey (401/403), `3` other failure. The message includes the transaction id, which finds the reason in the AIC logs.
- The token is never printed. The `begin` state file can finish the journey, keep it private (it is written with mode 600) and delete it when done.
- `--authenticator software` is for tests: the key is not protected. `--software-key-file <file>` saves it so you can test a sign-in.
- Tests: `cd client && npm test` (offline: option conversion, outcome format, software authenticator, service account assertion). A test with a real key: `docs/TESTING.md`.
- `tools/devices.mjs show|reset --host <tenant host> --user <userName>`: lists the security keys stored on one user (no key material) or removes them all, so a test can be repeated. For test users only.
- `tools/inspect-attestation.mjs <response.json>`: shows what a security key sent as attestation (format, AAGUID, certificate chain, the trust anchor a trust store would need). No key material, no network. See `docs/TESTING.md`, "Attestation".

## Long-running provisioning (keys shipped to users)

The journey matches the contract of vendor pre-registration services that drive AIC through the Journey API: a NameCallback, then a MetadataCallback with the registration data, then a HiddenValueCallback with the result, started with a caller token. For a flow that takes days, raise the journey duration as described above and keep `begin`'s state (or the vendor's) for that time.

## Test status

Offline: `cd client && npm test` runs the client's unit tests and the Authorize API Caller node's real script against mocked tenant bindings (every outcome, host handling, misconfiguration, no token in any log line), and checks that the script, the Node Designer export and the settings agree.

Verified on a test tenant (AIC, alpha realm):

- **Registration end to end over REST** with the journey in this repository: `register` with the software authenticator and with the `exec:` adapter path, and `begin` then `complete`. No password and no session are involved (`{"successUrl", "realm"}` only). The stored device profile is the one a browser registration produces, and **a user can sign in with a key registered by the client**. A second registration for the same user sends the existing credentials as `excludeCredentials`.
- **Physical security keys**, registered through `authenticators/python-fido2.py` (macOS, Python 3.14, python-fido2 2.x) following `docs/TESTING.md`: a YubiKey 4 (U2F only, attestation `fido-u2f`; the user then signed in in a browser with it) and a Yubico Security Key C NFC (CTAP2, attestation `packed`). python-fido2 2.2.1 refuses `userVerification: preferred` on a key that supports a PIN but has none set (browsers do not), so the adapter switches such a request to `discouraged` and says so.
- **Caller checks.** A call without a token, with a garbage token, and for an unknown user is refused with a generic `401 Login failure`; the logs show the reason (WARN) and never the token. Both validation endpoints answer an invalid token with 401.
- **Authorize API Caller node**, on journey copies and on the shipped journey (every setting is in `AuthorizeApiCaller/README.md`):
  - *Token Info* with a real service account token (Tenant Host Name empty, so the `Host` header is the host): the caller registered a key, and the AM log has the audit line `caller authorized: <service account id> (TOKENINFO at <tenant host>)`, one per call, without the token. An empty allow list ends in the Error outcome (logged ERROR `Allowed Caller IDs is empty`).
  - *Login Info* with a service account token (Accepted Roles at the defaults): the caller registered a key (`caller authorized: <id> (IDM at <tenant host>)`).
  - *ESV placeholders in the settings*: a string ESV in Tenant Host Name and as an entry of Required Scopes is substituted before the script runs. An ESV of type array is not expanded by the platform: it arrives as one entry of JSON text, and the node expands it itself (checked: an Allowed Caller IDs list holding only the array ESV let the listed service account register). A node that references an ESV that is not loaded yet cannot be saved (`Unable to evaluate the placeholder substitution`); applying the updates fixes that.
  - *Administrator tokens* (browser login, grant `authorization_code`): a tenant administrator's token with Token Info and the administrator's `sub` in Allowed Caller IDs registered a key. In Login Info mode IDM reports the single role `tenant-admins` for a tenant administrator and `super-admins` for a super administrator, not `openidm-admin`, so the default Accepted Roles deny them. The option **Accept Tenant Administrators** (off by default) adds both roles, and those roles never pass by role alone: the administrator must be named in Allowed Caller IDs. With a super administrator's token: option on and the administrator listed was authorized, option on with an empty list was denied, option off was denied.
- **Journey duration.** The default is 5 minutes (measured: a challenge submitted after 5.5 minutes is refused). With the journey's `treeTimeout` set to 10, `begin` followed by `complete` 5.5 minutes later succeeded.

What a real service account token reports (run with `client/tools/inspect-token.mjs`): tokeninfo answers 200 with `sub` = the service account id, `realm` `/`, `grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`, `aud` `service-account`, a `scope` list (including `fr:idm:*` and `fr:am:*`) and a short lifetime (`expires_in` 255 seconds in the test); `info/login` answers 200 with `authenticationId` = the same id and the roles `internal/role/openidm-svcacct` and `internal/role/openidm-authorized` (not `openidm-admin`). A tenant administrator's token from a browser login reports `sub` = the administrator's user id, `grant_type` `authorization_code`, `realm` `/`, and `info/login` answers 200 with `authenticationId` = the same id and the single role `tenant-admins`. A token is short-lived, so the client asks for a fresh one on every run when you give it a service account (`AIC_SA_ID`, `AIC_SA_JWK`).

Not verified (please test in your environment):

- The option **Accept Tenant Administrators** with a `tenant-admins` account (only a super administrator's token ran through the option) and with a tenant auditor (`tenant-auditors`, expected to be denied, covered by an offline test only).
- A CTAP2 key with a PIN set (user verification), resident keys (passkeys), a browser sign-in with a CTAP2 key registered through the client, and the adapter on Windows or Linux.
- Realms where the *WebAuthn Verification* or *WebAuthn Profile Encryption* realm services are configured (the test realm had neither). If profile encryption is enabled, `tools/devices.mjs show` reports the stored profiles as unreadable (it prints no key material in any case).

## Notes

- AIC logs a WARN `The class 'org.forgerock.util.promise.PromiseImpl' is not supported for scripting` for every call the Authorize API Caller node makes to the issuing server (the documented `httpClient.send(...).get()` pattern). It is noise today, but the message says the class may change.
- The Next-Gen HTTP client refuses a script-set `Authorization` header; the script uses the client's `token` option.
- IDM answers `info/login` with 200 for an anonymous caller. That is why, in Login Info mode, the role check and not the status code authorizes the call.
- `tokeninfo` needs no authentication: the token is the credential. In Login Info mode the journey also depends on IDM being available; if IDM is down callers are denied (safe, but provisioning stops).

## License

MIT, see [LICENSE](LICENSE).
