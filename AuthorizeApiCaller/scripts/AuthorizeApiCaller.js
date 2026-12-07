/**
 * Validates the OAuth 2.0 access token of an API caller by asking the server that issued it, then checks the
 * caller against an allow list, a realm, scopes or roles. Use it as the first node of a journey that API
 * clients call directly, before any callback is sent.
 *
 * The token is never parsed here (service account tokens are encrypted). The node calls an API with the token
 * as bearer token and the issuing server validates it (signature or decryption, expiry, revocation):
 * - TOKENINFO: GET /am/oauth2/tokeninfo returns the token's claims. The caller must be on the allow list, the
 *   token must come from the required realm and carry the required scopes.
 * - IDM: GET /openidm/info/login returns the caller's identity and roles. The caller must hold one of the
 *   accepted roles (plus tenant-admins and super-admins when Accept Tenant Administrators is on) and, when the
 *   allow list is not empty, be on it. A tenant administrator must always be on the allow list.
 * The host that validates the token is the configured Tenant Host Name, or the host the request arrived on
 * (the Host request header) when it is empty. The value must be a plain host name.
 *
 * The list settings (Allowed Caller IDs, Required Scopes, Accepted Roles) may reference an ESV of type array: the
 * platform hands it over as one entry holding the JSON text of the array, and the node expands it.
 *
 * The custom node needs the following outcomes defined:
 * - Authorized // The caller's token is valid and the caller passes every configured check
 * - Denied     // The token is missing, rejected by the issuing server, or the caller is not allowed
 * - Error      // REQUIRED OUTCOME. An error has occurred: see the logs for more details
 *
 * Logging: decisions are logged at WARN (audit trail), failures at ERROR. The token is never logged.
 */

//// CONSTANTS

var CONSTANTS = {
    KEYS: {
        CALLER_ID: "AuthorizeApiCaller_callerId"
    },
    DEFAULTS: {
        VALIDATION_MODE: "TOKENINFO",
        REQUIRED_REALM: "/",
        ACCEPTED_ROLES: ["internal/role/openidm-svcacct", "internal/role/openidm-admin"],
        AUTHORIZATION_HEADER_NAME: "authorization"
    },
    // Roles of the tenant's human administrators. Tenant auditors (tenant-auditors, read-only) are deliberately not here.
    TENANT_ADMIN_ROLES: ["tenant-admins", "super-admins"],
    VALIDATION_MODES: {
        TOKENINFO: "TOKENINFO",
        IDM: "IDM"
    },
    ANY_REALM: "*",
    TOKENINFO_PATH: "/am/oauth2/tokeninfo",
    IDM_LOGIN_INFO_PATH: "/openidm/info/login",
    HOST_PATTERN: /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/
};

var NodeOutcome = {
    AUTHORIZED: "Authorized",
    DENIED: "Denied",
    ERROR: "Error"
};

//// UTILITIES

/**
 * Returns the prefix used in every log line of this node.
 * @returns {string} The service name and version of the node.
 */
function logPrefix() {
    return `${nodeInfo.serviceName()} | ${nodeInfo.version()}`;
}

/**
 * Returns the first value of a request header, or null when the header is absent.
 * Request header values arrive as Java lists. The name is tried as given, then in lower case.
 * @param {string} name - The header name.
 * @returns {string|null} The first value of the header, or null.
 */
function getRequestHeader(name) {
    var values = requestHeaders.get(name);
    if (values === null || values === undefined) {
        values = requestHeaders.get(String(name).toLowerCase());
    }
    if (values === null || values === undefined || values.size() === 0) {
        return null;
    }
    return String(values.get(0));
}

/**
 * Returns a trimmed string property value, or the fallback when it is absent or blank.
 * @param {any} value - The raw property value.
 * @param {string|null} fallback - The value to return when the property is absent or blank.
 * @returns {string|null} The trimmed value, or the fallback.
 */
function stringOrDefault(value, fallback) {
    var text = value === null || value === undefined ? "" : String(value).trim();
    return text.length > 0 ? text : fallback;
}

/**
 * Converts a Java list, a JavaScript array, a space separated string or nothing into an array of trimmed,
 * non-empty strings.
 * @param {any} value - The list, array or string to convert.
 * @returns {string[]} The entries as strings. Empty when the value is null, undefined or empty.
 */
function toJsArray(value) {
    var result = [];
    var raw = [];
    var i;
    if (value === null || value === undefined) {
        return result;
    }
    if (typeof value === "string") {
        raw = value.split(" ");
    } else if (typeof value.length === "number") {
        // JavaScript array, Java array, or a Java list the engine exposes as array-like
        for (i = 0; i < value.length; i++) {
            raw.push(value[i]);
        }
    } else {
        // Java list
        for (i = 0; i < value.size(); i++) {
            raw.push(value.get(i));
        }
    }
    raw.forEach(function(entry) {
        var text = String(entry).trim();
        if (text.length > 0) {
            result.push(text);
        }
    });
    return result;
}

/**
 * Expands the entries that hold the JSON text of an array. An ESV of type array that is referenced from a list
 * setting arrives as ONE entry holding the JSON text of the whole array, for example ["id-1","id-2"], so each of
 * those entries is replaced by its items. Any other entry is kept as it is.
 * Throws when such an array holds anything but strings or numbers: skipping an item silently could weaken a check.
 * Never write the ESV placeholder syntax in this script, not even in a comment: the platform resolves placeholders
 * in the whole stored script, and AM does not start when one of them cannot be resolved.
 * @param {string[]} entries - The entries of a list setting, as returned by toJsArray.
 * @returns {string[]} The entries, with every JSON array entry replaced by its trimmed, non-empty items.
 */
function expandJsonArrayEntries(entries) {
    var result = [];
    entries.forEach(function(entry) {
        var items = null;
        if (entry.charAt(0) === "[" && entry.charAt(entry.length - 1) === "]") {
            try {
                var parsed = JSON.parse(entry);
                items = Array.isArray(parsed) ? parsed : null;
            } catch (e) {
                items = null;
            }
        }
        if (items === null) {
            result.push(entry);
            return;
        }
        items.forEach(function(item) {
            if (typeof item !== "string" && typeof item !== "number") {
                throw(`A list setting holds an array with an item that is not a string: ${JSON.stringify(entry.substring(0, 100))}`);
            }
            var text = String(item).trim();
            if (text.length > 0) {
                result.push(text);
            }
        });
    });
    return result;
}

/**
 * Reads a checkbox setting, failing closed: only the boolean true or the text "true" count as on. The usual
 * double negation would treat the text "false" as on, which would widen who may pass.
 * @param {any} value - The raw property value.
 * @returns {boolean} true only when the setting is explicitly on.
 */
function isOn(value) {
    return value === true || String(value).trim().toLowerCase() === "true";
}

/**
 * Extracts the bare access token from an Authorization header value ("Bearer <token>" or the bare token).
 * @param {string|null} headerValue - The header value, or null when the header is absent.
 * @returns {string|null} The token, or null when the value holds no usable token.
 */
function extractBearerToken(headerValue) {
    if (headerValue === null) {
        return null;
    }
    var value = String(headerValue).trim();
    var match = /^Bearer\s+(\S+)$/i.exec(value);
    if (match) {
        return match[1];
    }
    return value.length > 0 && value.indexOf(" ") < 0 ? value : null;
}

/**
 * Resolves the host that validates the token: the configured host, or the host the request arrived on.
 * Throws when no host is known or when the value is not a plain host name (no scheme, port or path).
 * @param {string|null} configuredHost - The Tenant Host Name property, or null when it is empty.
 * @returns {string} The host name.
 */
function resolveTenantHost(configuredHost) {
    var host = configuredHost ? configuredHost : getRequestHeader("host");
    if (!host) {
        throw("No tenant host name: Tenant Host Name is not configured and the request has no Host header.");
    }
    if (!CONSTANTS.HOST_PATTERN.test(host)) {
        throw(`${JSON.stringify(host.substring(0, 100))} is not a plain host name (no scheme, port or path). Set Tenant Host Name.`);
    }
    return host;
}

/**
 * Parses the JSON body of an HTTP response.
 * @param {Object} response - The response returned by httpClient.
 * @returns {Object} The parsed body.
 */
function parseJsonBody(response) {
    try {
        return response.json();
    } catch (e) {
        return JSON.parse(String(response.text()));
    }
}

/**
 * Calls an API with the caller's token as bearer token. The Next-Gen HTTP client refuses a script-set
 * Authorization header, so the token goes in through the "token" request option. Unlike the http-client
 * template this does not throw on a non-2xx status: a rejected token is a normal Denied outcome.
 * @param {string} url - The URL to call.
 * @param {string} token - The caller's access token.
 * @returns {{status: number, body: (Object|null)}} The HTTP status and, for status 200, the parsed body.
 */
function getWithBearerToken(url, token) {
    var options = {
        method: "GET",
        headers: {
            "Accept": "application/json"
        },
        token: token
    };
    var response = httpClient.send(url, options).get();
    return {
        status: response.status,
        body: response.status === 200 ? parseJsonBody(response) : null
    };
}

/**
 * Checks the token with AM's token info endpoint: AM validates the token and returns its claims.
 * @param {string} host - The host that validates the token.
 * @param {string} token - The caller's access token.
 * @param {string[]} allowedCallerIds - The subjects that may pass.
 * @param {string} requiredRealm - The realm the token must come from, or "*" for any realm.
 * @param {string[]} requiredScopes - The scopes the token must carry. Empty skips the scope check.
 * @returns {{callerId: string}|{reason: string}} The accepted caller, or the reason for the denial.
 */
function checkWithTokenInfo(host, token, allowedCallerIds, requiredRealm, requiredScopes) {
    var result = getWithBearerToken(`https://${host}${CONSTANTS.TOKENINFO_PATH}`, token);
    if (result.status !== 200) {
        return { reason: `AM did not accept the token (HTTP ${result.status})` };
    }

    var claims = result.body;
    var callerId = claims && claims.sub ? String(claims.sub) : null;
    var realm = claims && claims.realm ? String(claims.realm) : "";
    var scopes = toJsArray(claims ? claims.scope : null);
    if (callerId === null) {
        return { reason: "token info has no subject" };
    }
    if (requiredRealm !== CONSTANTS.ANY_REALM && realm !== requiredRealm) {
        return { reason: `caller ${callerId} has a token from realm "${realm}", expected "${requiredRealm}"` };
    }
    var missingScopes = requiredScopes.filter(function(scope) {
        return scopes.indexOf(scope) < 0;
    });
    if (missingScopes.length > 0) {
        return { reason: `caller ${callerId} lacks scope ${missingScopes.join(", ")} (token scopes: ${scopes.join(" ")})` };
    }
    if (allowedCallerIds.indexOf(callerId) < 0) {
        return { reason: `caller ${callerId} is not in the allow list` };
    }
    return { callerId: callerId };
}

/**
 * Checks the token with IDM's login info endpoint: IDM validates the token and returns who the caller is and
 * which roles it holds. IDM answers 200 for an anonymous caller too, so the role check is what authorizes.
 * A tenant administrator (role tenant-admins or super-admins) is never accepted by role alone: those roles are
 * held by every administrator of the tenant, and administrators can invite further ones, so such a caller must
 * be named in the allow list.
 * @param {string} host - The host that validates the token.
 * @param {string} token - The caller's access token.
 * @param {string[]} allowedCallerIds - The ids that may pass. Empty accepts any caller that holds an accepted role
 *   other than the tenant administrator roles.
 * @param {string[]} acceptedRoles - The caller must hold at least one of these roles.
 * @returns {{callerId: string}|{reason: string}} The accepted caller, or the reason for the denial.
 */
function checkWithIdm(host, token, allowedCallerIds, acceptedRoles) {
    var result = getWithBearerToken(`https://${host}${CONSTANTS.IDM_LOGIN_INFO_PATH}`, token);
    if (result.status !== 200) {
        return { reason: `IDM did not accept the token (HTTP ${result.status})` };
    }

    var identity = result.body;
    var callerId = identity && identity.authenticationId ? String(identity.authenticationId) : null;
    var roles = toJsArray(identity && identity.authorization ? identity.authorization.roles : null);
    if (callerId === null) {
        return { reason: "IDM returned no caller id" };
    }
    var heldRoles = acceptedRoles.filter(function(role) {
        return roles.indexOf(role) >= 0;
    });
    if (heldRoles.length === 0) {
        return { reason: `caller ${callerId} holds none of ${acceptedRoles.join(", ")} (IDM reported: ${roles.join(", ")})` };
    }
    var heldByRoleAlone = heldRoles.filter(function(role) {
        return CONSTANTS.TENANT_ADMIN_ROLES.indexOf(role) < 0;
    });
    if (allowedCallerIds.length === 0 && heldByRoleAlone.length === 0) {
        return { reason: `caller ${callerId} holds only tenant administrator roles (${heldRoles.join(", ")}) that other administrators hold too: list the caller in Allowed Caller IDs` };
    }
    if (allowedCallerIds.length > 0 && allowedCallerIds.indexOf(callerId) < 0) {
        return { reason: `caller ${callerId} is not in the allow list` };
    }
    return { callerId: callerId };
}

//// MAIN

(function() {
    outcome = NodeOutcome.ERROR;
    try {
        //// PARAMETERS
        var tenantFqdn = stringOrDefault(properties.tenantFqdn, null);
        var validationMode = stringOrDefault(properties.validationMode, CONSTANTS.DEFAULTS.VALIDATION_MODE);
        var allowedCallerIds = expandJsonArrayEntries(toJsArray(properties.allowedCallerIds));
        var requiredRealm = stringOrDefault(properties.requiredRealm, CONSTANTS.DEFAULTS.REQUIRED_REALM);
        var requiredScopes = expandJsonArrayEntries(toJsArray(properties.requiredScopes));
        var configuredRoles = expandJsonArrayEntries(toJsArray(properties.acceptedRoles));
        var acceptedRoles = (configuredRoles.length > 0 ? configuredRoles : CONSTANTS.DEFAULTS.ACCEPTED_ROLES).slice();
        if (isOn(properties.acceptTenantAdmins)) {
            CONSTANTS.TENANT_ADMIN_ROLES.forEach(function(role) {
                if (acceptedRoles.indexOf(role) < 0) {
                    acceptedRoles.push(role);
                }
            });
        }
        var authorizationHeaderName = stringOrDefault(properties.authorizationHeaderName, CONSTANTS.DEFAULTS.AUTHORIZATION_HEADER_NAME);

        if (validationMode !== CONSTANTS.VALIDATION_MODES.TOKENINFO && validationMode !== CONSTANTS.VALIDATION_MODES.IDM) {
            throw(`Validation Mode must be ${CONSTANTS.VALIDATION_MODES.TOKENINFO} or ${CONSTANTS.VALIDATION_MODES.IDM}, not "${validationMode}".`);
        }
        if (validationMode === CONSTANTS.VALIDATION_MODES.TOKENINFO && allowedCallerIds.length === 0) {
            throw("Allowed Caller IDs is empty: with Token Info nobody is allowed until it lists the caller ids.");
        }
        if (validationMode === CONSTANTS.VALIDATION_MODES.IDM && requiredScopes.length > 0) {
            throw("Required Scopes only applies to Token Info. Clear it or switch the Validation Mode.");
        }

        //// LOGIC
        var host = resolveTenantHost(tenantFqdn);
        var token = extractBearerToken(getRequestHeader(authorizationHeaderName));

        var verdict;
        if (token === null) {
            verdict = { reason: `no access token in the ${authorizationHeaderName} header` };
        } else if (validationMode === CONSTANTS.VALIDATION_MODES.IDM) {
            verdict = checkWithIdm(host, token, allowedCallerIds, acceptedRoles);
        } else {
            verdict = checkWithTokenInfo(host, token, allowedCallerIds, requiredRealm, requiredScopes);
        }

        if (verdict.reason) {
            logger.warn(`${logPrefix()}: caller denied: ${verdict.reason}`);
            nodeState.putShared(CONSTANTS.KEYS.CALLER_ID, null);
            outcome = NodeOutcome.DENIED;
        } else {
            nodeState.putShared(CONSTANTS.KEYS.CALLER_ID, verdict.callerId);
            logger.warn(`${logPrefix()}: caller authorized: ${verdict.callerId} (${validationMode} at ${host})`);
            outcome = NodeOutcome.AUTHORIZED;
        }
    } catch(e) {
        logger.error(`${nodeInfo.serviceName()} | ${nodeInfo.version()}: ${e}`);
        outcome = NodeOutcome.ERROR;
    }
    action.goTo(outcome);
}());
