# -*- coding: utf-8 -*-
"""
Module containing command for sending native SOL on the Solana network and for
deriving Solana addresses / public keys.

Solana uses the Ed25519 (EdDSA) curve, available on Cryptnox applet v2.0+. The
card derives the Ed25519 key, signs the raw transaction message bytes (Ed25519
is pure - the card hashes internally), and the resulting 64-byte signature is
assembled into a broadcastable transaction.

Every subcommand is built to run in a single invocation. The stored card
configuration only provides defaults; command-line flags override it following
the resolution order flag -> config -> built-in default.
"""
import json
import sys
from decimal import Decimal

import cryptnox_sdk_py
import requests
from tabulate import tabulate

from .command import Command
from .helper import security
from .helper.config import create_config_method
from .helper.helper_methods import sign

try:
    import enums
    from config import get_configuration
    from wallet import solana as wallet
except ImportError:
    from .. import enums
    from ..config import get_configuration
    from ..wallet import solana as wallet


class Solana(Command):
    """
    Command for sending payment and deriving keys on the Solana network
    """
    _name = enums.Command.SOLANA.value

    def _execute(self, card) -> int:
        action = self.data.solana_action

        if not self._authenticate(card):
            return -1

        try:
            if action == "config":
                return create_config_method(card, self.data.key, self.data.value, "solana")

            derivation, path, network, endpoint = self._resolve(card)

            if action == "address":
                return self._address(card, derivation, path)
            if action == "public-key":
                return self._public_key(card, derivation, path)
            if action == "send":
                return self._send(card, derivation, path, network, endpoint)
        except KeyError:
            print("Derivation is invalid")
            return 1
        except requests.RequestException as error:
            # requests.HTTPError is a subclass, so this covers both.
            print(f"There was an issue in communication: {error}")
            return -1
        except ValueError as error:
            print(f"Solana network error: {error}")
            return -1

        return 0

    def _authenticate(self, card) -> bool:
        """
        Open the card.

        When a PIN is supplied with ``-p/--pin`` it is used directly so the
        command runs without any interactive prompt; otherwise the standard
        interactive check is used (unchanged behaviour).

        :return: Whether the card is authenticated
        :rtype: bool
        """
        if card.open:
            return True

        pin = self._pin()
        if not pin:
            return self._check(card)

        card.check_init()
        if not card.valid_key:
            raise cryptnox_sdk_py.exceptions.SeedException("The key is not generated")

        return security._check_pin_code(card, pin)

    def _resolve(self, card):
        """
        Resolve derivation, path, network and endpoint using the order
        flag -> stored config -> built-in default.

        An explicit ``--endpoint`` always wins. When only ``--network`` is given
        the configured endpoint is ignored (it may point at a different network).

        :raises KeyError: When the resolved derivation name is not valid
        """
        config = get_configuration(card)["solana"]

        derivation_name = getattr(self.data, "derivation", None) or config.get("derivation") \
            or "DERIVE"
        derivation = cryptnox_sdk_py.Derivation[derivation_name]

        path = getattr(self.data, "path", None) or config.get("path") or wallet.PATH

        explicit_network = getattr(self.data, "network", None)
        explicit_endpoint = getattr(self.data, "endpoint", None)
        network = explicit_network or config.get("network") or "mainnet"
        if explicit_endpoint:
            endpoint = explicit_endpoint
        elif explicit_network:
            endpoint = ""
        else:
            endpoint = config.get("endpoint") or ""

        return derivation, path, network, endpoint

    def _pin(self) -> str:
        pin = getattr(self.data, "pin", None)
        if not pin:
            return ""
        return pin[0] if isinstance(pin, (list, tuple)) else str(pin)

    @staticmethod
    def _public_key_hex(card, derivation, path) -> str:
        # CURRENT_KEY signs/derives the active key: the path must be empty.
        derive_path = "" if derivation == cryptnox_sdk_py.Derivation.CURRENT_KEY else path
        return card.get_public_key(derivation, key_type=cryptnox_sdk_py.KeyType.ED25519,
                                   path=derive_path, compressed=False)

    def _address(self, card, derivation, path) -> int:
        public_key = Solana._public_key_hex(card, derivation, path)
        sol_address = wallet.address(public_key)

        if self._json():
            print(json.dumps({"address": sol_address}))
        else:
            print(sol_address)

        return 0

    def _public_key(self, card, derivation, path) -> int:
        public_key = Solana._public_key_hex(card, derivation, path)

        if self._json():
            print(json.dumps({"public_key": public_key}))
        else:
            print(public_key)

        return 0

    def _send(self, card, derivation, path, network, endpoint) -> int:
        if not wallet.sdk_supports_ed25519():
            print("This version of cryptnox-sdk-py does not support Solana (Ed25519).\n"
                  "Update it with: pip install --upgrade cryptnox-sdk-py")
            return -1

        api = wallet.SolanaApi(network, endpoint)

        public_key = Solana._public_key_hex(card, derivation, path)
        from_address = wallet.address(public_key)

        lamports = int(self.data.amount * wallet.LAMPORTS_PER_SOL)
        if lamports <= 0:
            print("Amount is too small: it rounds to 0 lamports")
            return 1

        balance_lamports = api.get_balance_lamports(from_address)
        if balance_lamports < lamports + wallet.BASE_FEE_LAMPORTS:
            print("Not enough funds for the transaction")
            return -2

        if lamports < wallet.RENT_EXEMPT_LAMPORTS:
            print(f"\nWarning: {self.data.amount} SOL is below the rent-exempt minimum "
                  f"(~{wallet.RENT_EXEMPT_LAMPORTS / wallet.LAMPORTS_PER_SOL} SOL). "
                  "A transfer to a new account may be rejected by the network.")

        balance = balance_lamports / wallet.LAMPORTS_PER_SOL
        if not self._skip_confirm() and \
                not Solana._confirm(from_address, self.data.address, balance, self.data.amount,
                                    api.url):
            print("Canceled by the user.")
            return -1

        # Confirm first, then fetch the blockhash and sign: the blockhash is only
        # valid for ~60-90 s, so fetching it before a blocking prompt risks expiry,
        # and signing before confirmation would consume the card counter on decline.
        blockhash = api.get_latest_blockhash()
        message = wallet.build_transfer_message(public_key, self.data.address, lamports, blockhash)
        message_bytes = bytes(message)

        print("\nSigning with the Cryptnox")
        sign_path = "" if derivation == cryptnox_sdk_py.Derivation.CURRENT_KEY else path
        try:
            signature = sign(card, message_bytes, derivation,
                             key_type=cryptnox_sdk_py.KeyType.ED25519, path=sign_path,
                             pin_code=self._pin())
        except ValueError as error:
            print(f"Error signing with the card: {error}")
            return -1

        # Belt-and-braces: reject a signature the card cannot verify against its
        # own derived key before we broadcast anything.
        if not wallet.verify_signature(public_key, message_bytes, signature):
            print("Card signature failed verification; aborting before broadcast.")
            return -1

        transaction = wallet.assemble_transaction(message, signature)
        tx_signature = api.send_transaction(transaction)

        if self._json():
            print(json.dumps({
                "transaction_id": str(tx_signature),
                "from": from_address,
                "to": self.data.address,
                "amount": str(self.data.amount),
                "network": network,
            }))
        else:
            print(f"\nTransaction id: {tx_signature}\n"
                  f"Balance might take some time to be refreshed.")

        return 0

    def _json(self) -> bool:
        return bool(getattr(self.data, "json", False))

    def _skip_confirm(self) -> bool:
        if getattr(self.data, "yes", False):
            return True
        try:
            return not sys.stdin.isatty()
        except (ValueError, AttributeError):
            # No usable stdin (e.g. detached / closed): treat as non-interactive.
            return True

    @staticmethod
    def _confirm(from_address: str, to_address: str, balance: float, amount: Decimal,
                 rpc_url: str = "") -> bool:
        fee = Decimal(wallet.BASE_FEE_LAMPORTS) / wallet.LAMPORTS_PER_SOL

        def sol(value) -> str:
            # Fixed-point SOL amount; avoids Decimal/float exponent notation (e.g. 5E-6)
            return f"{Decimal(str(value)):f}"

        tabulate_table = [
            ["BALANCE:", sol(balance), "SOL", "ON", "ACCOUNT:", f"{from_address}"],
            ["TRANSACTION:", sol(amount), "SOL", "TO", "ACCOUNT:", f"{to_address}"],
            ["MAX FEE:", sol(fee)],
            ["MAX TOTAL:", sol(amount + fee)],
            ["NETWORK:", rpc_url],
        ]

        print("\n\n--- Transaction Ready --- \n")
        # disable_numparse: keep the pre-formatted fixed-point strings as-is;
        # otherwise tabulate re-parses them and renders e.g. 0.000005 as "5e-06".
        print(tabulate(tabulate_table, tablefmt='plain', disable_numparse=True), "\n")
        conf = input("Confirm ? [y/N] > ")

        return conf.lower() == "y"
