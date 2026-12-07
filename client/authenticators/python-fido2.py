#!/usr/bin/env python3
"""Authenticator adapter for webauthn-provision.mjs, based on python-fido2 (Yubico, version 2.x).

Reads {"publicKey": <PublicKeyCredentialCreationOptionsJSON>, "origin": "https://host"} on stdin,
asks the attached FIDO device to create the credential (PIN and touch prompts go to the terminal),
and prints a RegistrationResponseJSON on stdout. It says on stderr which key it uses. With more than
one FIDO device attached it refuses and lists them: unplug the others, or choose one with
WA_FIDO_DEVICE_PRODUCT=<text in the product name, matching exactly one device> or WA_FIDO_DEVICE_INDEX=<number>.

Install: pip install "fido2>=2.0"
Use:     webauthn-provision.mjs register --host H --user U --authenticator "exec:python3 authenticators/python-fido2.py"

Tested on macOS (Python 3.14, python-fido2 2.x) with a YubiKey 4, a U2F-only key: python-fido2 then uses
the CTAP1 path (attestation format fido-u2f, no PIN) and registration through the journey succeeded. A Yubico
Security Key C NFC (CTAP2, no PIN set, attestation format packed) registered as well. A PIN, user
verification and resident keys were not tested yet. The structure follows the python-fido2 2.x examples (examples/credential.py). Windows (needs
an elevated shell for direct HID access) and Linux (needs a udev rule) were not tested. Needs Python 3.10+.
Exit codes: 0 done, 2 no (or no single) FIDO device, 3 the key or the client refused (message on stderr).
"""
import getpass
import json
import os
import sys

from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.hid import CtapHidDevice
from fido2.utils import websafe_encode

REASONS = {
    ClientError.ERR.DEVICE_INELIGIBLE: "This key is already registered for this user, or it does not support what the journey asks for.",
    ClientError.ERR.TIMEOUT: "Timed out or cancelled: the key was not touched in time.",
    ClientError.ERR.CONFIGURATION_UNSUPPORTED: "The key does not support the requested settings (algorithm, resident key or user verification).",
    ClientError.ERR.BAD_REQUEST: "The key refused the request (wrong or missing PIN?).",
}


class TerminalInteraction(UserInteraction):
    def prompt_up(self):
        print("Touch the security key now...", file=sys.stderr)

    def request_pin(self, permissions, rp_id):
        return getpass.getpass("Security key PIN: ")

    def request_uv(self, permissions, rp_id):
        print("User verification required.", file=sys.stderr)
        return True


def describe(device):
    ctap2 = "yes" if device.capabilities & 0x04 else "no, U2F only"
    return f"{device.product_name} (CTAP2: {ctap2})"


def choose_device():
    """One attached key is used. With several, the choice must be explicit: a registration binds the key it is made on."""
    devices = list(CtapHidDevice.list_devices())
    if not devices:
        print("No FIDO device found. Insert the security key and try again.", file=sys.stderr)
        sys.exit(2)
    product = os.environ.get("WA_FIDO_DEVICE_PRODUCT")
    if product:
        matches = [d for d in devices if product.lower() in (d.product_name or "").lower()]
        if len(matches) != 1:
            print(f'WA_FIDO_DEVICE_PRODUCT="{product}" matches {len(matches)} of {len(devices)} attached devices, it must match exactly one:', file=sys.stderr)
            for index, device in enumerate(devices):
                print(f"  {index}: {describe(device)}", file=sys.stderr)
            sys.exit(2)
        print(f"Using: {describe(matches[0])}", file=sys.stderr)
        return matches[0]
    choice = os.environ.get("WA_FIDO_DEVICE_INDEX")
    if len(devices) > 1 and choice is None:
        print("More than one FIDO device is attached. Unplug the others, or choose one with WA_FIDO_DEVICE_INDEX=<number>:", file=sys.stderr)
        for index, device in enumerate(devices):
            print(f"  {index}: {describe(device)}", file=sys.stderr)
        sys.exit(2)
    index = int(choice) if choice is not None else 0
    if not 0 <= index < len(devices):
        print(f"WA_FIDO_DEVICE_INDEX={index} is out of range: {len(devices)} device(s) found.", file=sys.stderr)
        sys.exit(2)
    print(f"Using: {describe(devices[index])}", file=sys.stderr)
    return devices[index]


def main():
    request = json.load(sys.stdin)
    options = request["publicKey"]
    origin = request["origin"]

    device = choose_device()

    client = Fido2Client(
        device,
        client_data_collector=DefaultClientDataCollector(origin),
        user_interaction=TerminalInteraction(),
    )
    # "preferred" means: use user verification if the key can. python-fido2 2.2.1 instead fails with
    # CONFIGURATION_UNSUPPORTED when the key supports a PIN but none is set yet (a new key). Browsers
    # carry on without user verification in that case, so do the same. "required" is left alone.
    key_options = client.info.options
    selection = options.get("authenticatorSelection") or {}
    uv_supported = any(name in key_options for name in ("uv", "clientPin", "bioEnroll"))
    uv_configured = any(key_options.get(name) for name in ("uv", "clientPin", "bioEnroll"))
    if selection.get("userVerification", "preferred") == "preferred" and uv_supported and not uv_configured and not key_options.get("alwaysUv"):
        options["authenticatorSelection"] = {**selection, "userVerification": "discouraged"}
        print("The key has no PIN or user verification set up: registering without it (the journey asks for 'preferred').", file=sys.stderr)

    try:
        result = client.make_credential(options)
    except ClientError as error:
        print(f"{REASONS.get(error.code, 'The key reported an error.')} ({error.code.name}; cause: {error.cause})", file=sys.stderr)
        sys.exit(3)

    response = result.response
    print(
        json.dumps(
            {
                "id": websafe_encode(bytes(result.raw_id)),
                "rawId": websafe_encode(bytes(result.raw_id)),
                "type": "public-key",
                "authenticatorAttachment": "cross-platform",
                "response": {
                    "clientDataJSON": websafe_encode(bytes(response.client_data)),
                    "attestationObject": websafe_encode(bytes(response.attestation_object)),
                },
                "clientExtensionResults": {},
            }
        )
    )


if __name__ == "__main__":
    main()
