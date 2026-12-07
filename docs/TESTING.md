# Test run with a real security key

Registers a physical FIDO2 key (for example a YubiKey) for a test user through the `WebAuthnProvisioning` journey, then signs in with it.

## What you need

- Node 18+ and Python 3.10+ on the machine the key is plugged into.
- A FIDO2 security key.
- A **test user** in the tenant. Use a dedicated one: the journey adds a key to whatever user it is given, and `tools/devices.mjs reset` removes all keys of that user.
- Credentials of a caller that the journey accepts: an AIC service account whose id is in the Authorize API Caller node's **Allowed Caller IDs** (see `SECURITY.md`), either as id + key file or as a fresh access token (a token lives about four minutes).
- A journey that signs in with a security key (username, then the WebAuthn Authentication node) for the last check.

## First time

```
# 1. In the client folder of this project; set the two values used below
cd <path to>/WebAuthnProvisioning/client
export AIC_HOST=<tenant host>
export WA_USER=<test user name>

# 2. Python environment with python-fido2 (needs Python 3.10 or newer; kept outside the project)
python3 --version
python3 -m venv ~/.venvs/webauthn-provision
source ~/.venvs/webauthn-provision/bin/activate
pip install "fido2>=2.0"

# 3. Is the key visible? Prints a list with one entry per attached key; [] means none was found
python3 -c "from fido2.hid import CtapHidDevice; print(list(CtapHidDevice.list_devices()))"

# 4. Caller credentials: a service account (a token is requested on every run) ...
export AIC_SA_ID=<service account id>
export AIC_SA_JWK=@/path/to/service-account-jwk.json
#    ... or a fresh access token, requested right before step 5 or 6:
# export AIC_ACCESS_TOKEN=<token>

# 5. Pre-flight, touches no key: the token is accepted and the test user has no key yet ("keys": 0)
node tools/inspect-token.mjs --host $AIC_HOST
node tools/devices.mjs show --host $AIC_HOST --user $WA_USER

# 6. Register the key: enter the key's PIN if it has one, then touch it when prompted
node webauthn-provision.mjs register --host $AIC_HOST --user $WA_USER \
     --authenticator "exec:python3 authenticators/python-fido2.py"
#    Expected: {"status":"registered","user":"...","credentialId":"..."}

# 7. The key is stored for the user: "keys": 1 and the same credentialId
node tools/devices.mjs show --host $AIC_HOST --user $WA_USER
```

8. Sign in with the key (browser, private window): open the sign-in journey that uses a security key, enter the test user's name, and use the key (PIN, touch). Success is the usual landing page of the realm. The test user has no password; the journey is passwordless.

9. Clean up when you are done (removes all keys of the test user): `node tools/devices.mjs reset --host $AIC_HOST --user $WA_USER`

## Subsequent runs

The Python environment exists, so step 2 reduces to activating it.

```
cd <path to>/WebAuthnProvisioning/client
export AIC_HOST=<tenant host>
export WA_USER=<test user name>
source ~/.venvs/webauthn-provision/bin/activate
export AIC_SA_ID=<service account id>
export AIC_SA_JWK=@/path/to/service-account-jwk.json     # or a fresh AIC_ACCESS_TOKEN

# The same key cannot be registered twice for one user (excludeCredentials): clear the user first if it has a key
node tools/devices.mjs reset --host $AIC_HOST --user $WA_USER

node webauthn-provision.mjs register --host $AIC_HOST --user $WA_USER \
     --authenticator "exec:python3 authenticators/python-fido2.py"
node tools/devices.mjs show --host $AIC_HOST --user $WA_USER
```

Then sign in (step 8) and clean up (step 9) as above.

## If something fails

| Message | Meaning |
| --- | --- |
| `No FIDO device found` (adapter exit code 2) | The key is not visible: re-insert it, close other apps that use it, repeat step 3. |
| `More than one FIDO device is attached` (adapter exit code 2) | The adapter will not guess which key to register. Unplug the others, or select one: `WA_FIDO_DEVICE_PRODUCT="<text from the product name>"` (must match exactly one device, stable between runs) or `WA_FIDO_DEVICE_INDEX=<number>` (the order can change between runs). The adapter always prints `Using: <product> (CTAP2: ...)` so you can see which key it took. |
| `DEVICE_INELIGIBLE` (adapter exit code 3) | The key already holds a credential for this user (run `reset`), or it does not support the settings of the Register Security Key node. |
| `TIMEOUT` | The key was not touched in time (the request allows about a minute). |
| `BAD_REQUEST` | The key refused the request: wrong or missing PIN, or the PIN is blocked. |
| `CONFIGURATION_UNSUPPORTED` ... `User verification not configured/supported` | The journey asks for user verification and the key has no PIN set. With **User verification** `PREFERRED` (the default of this journey) the adapter registers without it and says so. With `REQUIRED` the key needs a PIN first. |
| `refused by the journey` (client exit code 2) | The caller was not accepted: wrong token, or its id is not in the node's Allowed Caller IDs (or the node is misconfigured, which ends in its Error outcome and the same 401). `tools/inspect-token.mjs` shows what the tenant reports; the node's log line says why (filter `/payload/message co "caller denied"` in source `am-core`; a misconfiguration is an ERROR line). |
| `No credentials` | `AIC_SA_ID` + `AIC_SA_JWK` or `AIC_ACCESS_TOKEN` is not set in this terminal. |
| `Expected exactly one ... with userName` | The test user does not exist (or the name is not unique). |

## Attestation (what the key proves about itself)

With the node setting **Preferred mode of attestation** at `DIRECT`, AIC asks the key for an attestation statement. To see what your key sends, run the registration in steps and look at the response before completing it:

```
WA_TMP=$(mktemp -d) \
&& node webauthn-provision.mjs begin --host $AIC_HOST --user $WA_USER --journey <journey with DIRECT> --state-file $WA_TMP/state.json > $WA_TMP/options.json \
&& python3 authenticators/python-fido2.py < $WA_TMP/options.json > $WA_TMP/response.json \
&& node tools/inspect-attestation.mjs $WA_TMP/response.json \
&& node webauthn-provision.mjs complete --state-file $WA_TMP/state.json --response-file $WA_TMP/response.json ; \
node tools/devices.mjs reset --host $AIC_HOST --user $WA_USER ; rm -rf $WA_TMP
```

The chain stops at the first failing step (touch the key when prompted); the last line always runs. An access token lives only about four minutes and every step uses the credentials in your environment, so request a fresh `AIC_ACCESS_TOKEN` right before pasting this block, or export `AIC_SA_ID` + `AIC_SA_JWK` (and `unset AIC_ACCESS_TOKEN`, which takes precedence) so each step requests its own token.

`inspect-attestation.mjs` prints the format (`packed`, `none`, ...), the AAGUID (the key model), and the certificate chain with subject, issuer and validity. `chain.trustAnchorNeeded` is the root certificate the chain leads to (the certificate you would put in a trust store). It prints no key material. The `begin` to `complete` gap must stay inside the journey's duration (5 minutes by default).

## Without a key

`--authenticator software` creates a random software key instead (nothing to plug in, nothing to sign in with later unless `--software-key-file <file>` keeps the private key). Use it to check the journey and the caller credentials before involving hardware.
