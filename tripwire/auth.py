"""Request signing between validators and miners.

Live mode uses Bittensor v11's ``btauth/1`` (``bittensor.http_auth``): every
request carries the validator hotkey's signature over method, path, body,
receiver and a fresh nonce, so a miner knows exactly which registered
validator is asking and replays are rejected.

Mock mode (local testing only) sends the caller's name in a plain header and
refuses to run on anything but localhost.
"""

from __future__ import annotations

from typing import Dict, Iterable, Mapping, Optional

MOCK_HEADER = "X-Tripwire-Mock-Hotkey"


class AuthFailed(Exception):
    pass


class MockAuth:
    def __init__(self, my_hotkey: str):
        self.my_hotkey = my_hotkey

    def sign(self, method: str, path: str, body: bytes, receiver: str) -> Dict[str, str]:
        return {MOCK_HEADER: self.my_hotkey}

    def verify(self, headers: Mapping[str, str], body: bytes, method: str, path: str) -> str:
        lowered = {k.lower(): v for k, v in headers.items()}
        caller = lowered.get(MOCK_HEADER.lower())
        if not caller:
            raise AuthFailed("missing mock hotkey header")
        return caller

    def set_trusted_senders(self, hotkeys: Iterable[str]) -> None:
        pass


class BittensorAuth:
    """Thin wrapper over ``bittensor.http_auth`` (bittensor >= 11)."""

    def __init__(self, wallet):
        import bittensor as bt
        from bittensor.sp_core import CRYPTO_SR25519

        self._bt = bt
        self._sr25519 = CRYPTO_SR25519
        self.wallet = wallet
        self.my_hotkey = wallet.hotkey.ss58_address

    def sign(self, method: str, path: str, body: bytes, receiver: str) -> Dict[str, str]:
        return self._bt.http_auth.sign(
            self.wallet, method=method, path=path, body=body, receiver_ss58=receiver
        )

    def set_trusted_senders(self, hotkeys: Iterable[str]) -> None:
        """Only these hotkeys (validators with a permit) may call us."""
        schemes = {h: self._sr25519 for h in hotkeys}
        if schemes:
            self._bt.http_auth.configure_verifier(self.my_hotkey, trusted_sender_schemes=schemes)

    def verify(self, headers: Mapping[str, str], body: bytes, method: str, path: str) -> str:
        try:
            caller = self._bt.http_auth.verify(
                headers, body, method=method, path=path, self_hotkey_ss58=self.my_hotkey
            )
        except self._bt.http_auth.AuthError as e:
            raise AuthFailed(str(e)) from None
        return caller.hotkey_ss58
