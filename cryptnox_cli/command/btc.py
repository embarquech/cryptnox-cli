# -*- coding: utf-8 -*-
"""
Module containing command for sending funds
"""
from typing import List

import cryptnox_sdk_py

from concurrent.futures import ThreadPoolExecutor

from .command import Command
from .helper import ui
from .helper.config import create_config_method
from .helper.helper_methods import get_derivation, is_single_key, sign
from .helper.security import check_pin_code

try:
    import enums
    from config import get_configuration
    from wallet.btc import BTCwallet, BlkHubApi, encode_message_signature, message_hash, verify_message
except ImportError:
    from .. import enums
    from ..config import get_configuration
    from ..wallet.btc import BTCwallet, BlkHubApi, encode_message_signature, message_hash, verify_message


class Btc(Command):
    """
    Command for sending payment on Bitcoin and Ethereum networks
    """
    _name = enums.Command.BTC.value

    def execute(self, serial_number: int = None) -> int:
        """
        Base class method overridden because verifying a signature needs no card.
        """
        if self.data.action == "verify":
            self.serial_number = serial_number
            return self._verify_message()

        return super().execute(serial_number)

    def _verify_message(self) -> int:
        try:
            message = self._get_message("Text that was signed: ")
            valid = verify_message(self.data.address, self.data.signature, message)
        except (ui.ExitException, ValueError) as error:
            print(error)
            return -1

        print(f"\nAddress: {self.data.address}\nMessage: {message}")
        if not valid:
            print("\nINVALID: this text was not signed with the key of this address.")
            return -1

        print("\nVALID: this text was signed with the key of this address.")
        return 0

    def _get_message(self, prompt: str) -> str:
        return " ".join(self.data.message) or ui.input_with_exit(prompt)

    def _execute(self, card) -> int:
        if card.type != ord("B"):
            print("Method not supported with this card type.")
            return -2

        self._check(card, multi_step=True)

        if self.data.action == "send":
            self._send(card)
        if self.data.action == "sign":
            return self._sign_message(card)
        if self.data.action == "config":
            return create_config_method(card, self.data.key, self.data.value, "btc")

        return 0

    def _send(self, card: cryptnox_sdk_py.Card) -> None:
        config = get_configuration(card)["btc"]
        network = self.data.network or config.get("network", "testnet")

        try:
            derivation = get_derivation(card, config["derivation"])
        except KeyError:
            print("Derivation is invalid")
            return

        endpoint = BlkHubApi(network, config.get("api_key", ""), config.get("endpoint", ""))

        path = b"" if derivation == cryptnox_sdk_py.Derivation.CURRENT_KEY else BTCwallet.PATH
        pubkey = card.get_public_key(derivation, path=path)

        wallet = BTCwallet(pubkey, network, endpoint, card)
        print("Sending BTC")
        amount = int(self.data.amount * 10 ** 8)
        if not is_single_key(card):
            card.derive(path=BTCwallet.PATH)

        if self.data.fees:
            fees = self.data.fees
            utx_os = wallet.get_utx_os()
        else:
            with ThreadPoolExecutor(max_workers=2) as executor:
                f_fees = executor.submit(endpoint.get_fee_estimates)
                f_utxos = executor.submit(wallet.get_utx_os)
            fees = f_fees.result()
            utx_os = f_utxos.result()
            print(f"\nUsing fee (override with -f): {fees} Satoshi\n")

        try:
            wallet.prepare(self.data.address, amount, fees, utx_os=utx_os)

            signatures = Btc._sign(card, derivation, wallet.data_hash)
            message = wallet.send(self.data.address, amount, signatures)
        except Exception as error:
            print(error)
            return

        if message.startswith("\nDONE"):
            print(f"\nTransaction id: {message[13:]}\nBalance might take 30 s to be refreshed")

    def _sign_message(self, card: cryptnox_sdk_py.Card) -> int:
        config = get_configuration(card)["btc"]

        try:
            derivation = get_derivation(card, config["derivation"])
        except KeyError:
            print("Derivation is invalid")
            return 1

        try:
            message = self._get_message("Text to sign: ")
        except ui.ExitException as error:
            print(error)
            return -1

        path = "" if derivation == cryptnox_sdk_py.Derivation.CURRENT_KEY else BTCwallet.PATH
        pubkey = card.get_public_key(derivation, path=path)
        address = BTCwallet(pubkey, config.get("network", "testnet"), None, card).address
        digest = message_hash(message)

        print("\nSigning with the Cryptnox")
        try:
            signature = encode_message_signature(digest, sign(card, digest, derivation, path=path), pubkey)
        except ValueError as error:
            print(error)
            return -1

        print(f"\nAddress:   {address}\nPrefix:    Bitcoin Signed Message (standard, added automatically)\n"
              f"Message:   {message}\nSignature: {signature}")

        return 0

    @staticmethod
    def _sign(card: cryptnox_sdk_py.Card, derivation: cryptnox_sdk_py.Derivation,
              data_hashes: List[bytes]) -> List[bytes]:
        signatures = []
        if card.auth_type == cryptnox_sdk_py.AuthType.PIN and len(data_hashes) > 1:
            pin_code = check_pin_code(card)
        else:
            pin_code = ""

        for index, data_hash in enumerate(data_hashes):
            print("\nSigning INPUT #", index + 1)
            signatures.append(sign(card, data_hash, derivation, path=BTCwallet.PATH, pin_code=pin_code))

        return signatures
