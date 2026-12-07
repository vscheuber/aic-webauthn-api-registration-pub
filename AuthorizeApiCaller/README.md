# Authorize API Caller

## Description

Validates the OAuth 2.0 access token of an API caller by asking the server that issued it, and checks the caller against an allow list, a realm, scopes or roles. Use it as the first node of a journey that API clients call directly (for example through the REST authenticate endpoint), before any callback is sent. The node never reads the token itself and stores no secret: AM's token info endpoint or IDM's login info endpoint validates the token, and the node decides on the answer.

## Configuration

| Property | Description | Type | Required | Default Value |
|----------|-------------|------|----------|---------------|
| Tenant Host Name | Host name of the tenant that validates the token, for example openam-example.forgeblocks.com (no scheme, port or path). Leave empty to use the host name the request arrived on (the Host request header). | STRING | No | N/A |
| Validation Mode | How the token is validated. Token Info asks the AM token info endpoint and checks the caller id, realm and scopes. Login Info asks the IDM login info endpoint and checks the roles of the caller. | STRING | Yes | `TOKENINFO` |
| Allowed Caller IDs | The callers that may pass: the subject of the token (Token Info) or the id IDM reports (Login Info). For a service account this is the service account id. Required for Token Info. With Login Info an empty list accepts any caller that holds an accepted role (a tenant administrator must always be listed). | Multi-Valued String | No | N/A |
| Required Realm | Token Info only. The realm the token must come from. Service account and administrator tokens come from the root realm (/). Use * to accept any realm. | STRING | No | `/` |
| Required Scopes | Token Info only. Scopes the token must carry; all of them are required. Leave empty to skip the scope check. | Multi-Valued String | No | N/A |
| Accepted Roles | Login Info only. The caller must hold at least one of these roles. Do not add internal/role/openidm-authorized: every authenticated IDM user holds it. The tenant administrator roles (tenant-admins, super-admins) never pass by role alone: such a caller must also be listed in Allowed Caller IDs. | Multi-Valued String | No | `internal/role/openidm-svcacct`, `internal/role/openidm-admin` |
| Accept Tenant Administrators | Login Info only. Also accept callers that IDM reports with a tenant administrator role: tenant-admins or super-admins (tenant auditors are never accepted). Administrators can invite further administrators, so a tenant administrator must also be listed in Allowed Caller IDs (with Token Info the allow list always applies). Off by default. | Boolean | No | `false` |
| Authorization Header Name | Name of the request header that carries the access token, as Bearer <token> or the bare token. | STRING | No | `authorization` |

## Outcomes

- **Authorized**: The token is valid and the caller passes every configured check. The caller id is stored in shared state under `AuthorizeApiCaller_callerId`.
- **Denied**: The token is missing, the issuing server rejects it, or the caller is not allowed (id, realm, scope or role). The reason is logged at WARN and the state key is cleared.
- **Error**: The node is misconfigured (for example Token Info with an empty Allowed Caller IDs, or a host that is not a plain host name), no host can be determined, or an exception occurred. The cause is logged at ERROR.

## Example Usage

### Service account may call a journey (Token Info)
An API client authenticates with an AIC service account and sends its access token. Only that service account may pass.
- **Validation Mode**: `TOKENINFO`
- **Allowed Caller IDs**: `<the service account id>`
- **Required Realm**: `/`
- **Required Scopes**: `fr:idm:*`

Connect Authorized to the next step and both Denied and Error to the failure branch, so a misconfiguration fails closed.

### Any service account or administrator (Login Info)
The journey accepts every caller that IDM recognizes as a service account or as an IDM administrator, with no per-caller list.
- **Validation Mode**: `IDM`
- **Accepted Roles**: `internal/role/openidm-svcacct`, `internal/role/openidm-admin`
- **Allowed Caller IDs**: empty

### A named tenant administrator (Login Info)
A person who signs in to the tenant as an administrator (a browser login) is reported by IDM with a tenant administrator role, not with an IDM administrator role: `tenant-admins` for a tenant administrator (checked on a development tenant) and `super-admins` for a super administrator. Every administrator holds one of them, and administrators can invite further administrators, so the node accepts these roles only for callers you name. Tenant auditors (`tenant-auditors`, read-only) are never accepted.
- **Validation Mode**: `IDM`
- **Accept Tenant Administrators**: on
- **Allowed Caller IDs**: `<the administrator's user id>`

With an empty Allowed Caller IDs such an administrator is Denied. Token Info needs no option for this: list the administrator's `sub`.

### Pinned host
The tenant is reachable under a front end that forwards any Host value, so the node must not trust the header.
- **Tenant Host Name**: `openam-example.forgeblocks.com`
- **Validation Mode**: `TOKENINFO`
- **Allowed Caller IDs**: `<the service account id>`

## Notes

- **Where the host comes from.** With Tenant Host Name empty the node validates the token at the host the request arrived on, so it follows custom domain aliases of the tenant. The value must be a plain host name; anything else is an Error. A caller who can make the front end forward a request with a Host value of their choice could then choose where the token is validated. The front end of a PingOne Advanced Identity Cloud tenant answered HTTP 400 to a Host value that is not one of the tenant's names (checked on a development tenant), but set Tenant Host Name wherever you cannot rely on that.
- **Token Info needs an allow list.** Any valid token has a subject, so without Allowed Caller IDs every token holder would pass. The node refuses to run that way (Error).
- **Login Info answers 200 for an anonymous caller.** The role check, not the HTTP status, authorizes the caller.
- **Tenant administrators are always named.** The roles `tenant-admins` and `super-admins` are held by every administrator of that kind, and administrators can invite more, so the node never accepts them by role alone, whether they come from the option Accept Tenant Administrators or from Accepted Roles: the caller must be on Allowed Caller IDs, so a newly invited administrator does not pass until someone adds the id. The denial log says so (`holds only tenant administrator roles (...) ... list the caller in Allowed Caller IDs`). The option reads as on only for `true`; any other value is off. Find an administrator's id with `client/tools/inspect-token.mjs` run with that administrator's token (a tenant administrator cannot see other administrators in the admin console, so each administrator brings their own id).
- **Logging.** Decisions are logged at WARN under the node's service name (`caller authorized: <id> (<mode> at <host>)` or `caller denied: <reason>`). The token is never logged. Every call to the issuing server also makes AIC log a WARN about `PromiseImpl` ("not supported for scripting"); it is noise from the documented `httpClient` pattern.
- **Short-lived tokens.** Service account tokens live a few minutes, so a long-running client should request a token per call.
- **No placeholder text in the script.** AIC resolves ESV placeholders in the whole stored configuration, the script text included, and AM does not start when one of them cannot be resolved, even if it only sits in a comment. This script contains none (a test checks it); keep it that way when you edit the script.
- **ESV placeholders.** The settings accept ESV placeholders such as `&{esv.my.variable}`. Checked on a development tenant: a string ESV in Tenant Host Name and a string ESV as an entry of Required Scopes were both substituted before the script ran. AIC resolves the placeholder when the node is saved, so the ESV must be loaded first (apply the updates after creating it) or the save is refused. An ESV of type **array** can fill a whole list setting (Allowed Caller IDs, Required Scopes or Accepted Roles): AIC hands it to the script as a single entry of JSON text (`["id-1","id-2"]`) and the node expands that entry into its items (checked on a development tenant: an Allowed Caller IDs list holding only an array ESV let the listed service account pass). Put the placeholder alone in an entry; other entries of the list are kept as they are, and text that is not a JSON array stays literal. An array with an item that is not a string or a number is an Error, and an empty array leaves the list empty (with Token Info that is an Error too).
