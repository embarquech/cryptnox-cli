# -*- coding: utf-8 -*-
"""
Tests for cards holding a lone private key (WIF import), which can't derive paths
"""
import unittest
from types import SimpleNamespace
from unittest import mock

import cryptnox_sdk_py

from cryptnox_cli.command.card import info
from cryptnox_cli.command.helper.helper_methods import get_derivation, is_single_key, sign
from cryptnox_cli.config import get_default_configuration

PUBLIC_KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
UNCOMPRESSED_PUBLIC_KEY = ("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                           "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
ADDRESS = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
ETH_ADDRESS = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"


def _card(seed_source):
    return SimpleNamespace(seed_source=seed_source, get_public_key=mock.Mock(return_value=PUBLIC_KEY))


class SingleKeyTest(unittest.TestCase):
    def test_single_key_uses_current_key(self):
        card = _card(cryptnox_sdk_py.SeedSource.SINGLE)
        self.assertTrue(is_single_key(card))
        self.assertEqual(get_derivation(card, "DERIVE"), cryptnox_sdk_py.Derivation.CURRENT_KEY)

    def test_seed_keeps_configured_derivation(self):
        card = _card(cryptnox_sdk_py.SeedSource.EXTERNAL)
        self.assertFalse(is_single_key(card))
        self.assertEqual(get_derivation(card, "DERIVE"), cryptnox_sdk_py.Derivation.DERIVE)

    def test_invalid_derivation_is_still_rejected(self):
        with self.assertRaises(KeyError):
            get_derivation(_card(cryptnox_sdk_py.SeedSource.SINGLE), "INVALID")

    def test_refused_signature_is_explained(self):
        exceptions = cryptnox_sdk_py.exceptions
        for source, status, expected in (
                (cryptnox_sdk_py.SeedSource.SINGLE, b"\x69\x85", exceptions.KeySelectionException),
                (cryptnox_sdk_py.SeedSource.SINGLE, b"\x67\x00", exceptions.GenericException),
                (cryptnox_sdk_py.SeedSource.EXTERNAL, b"\x69\x85", exceptions.GenericException)):
            card = _card(source)
            card.sign = mock.Mock(side_effect=exceptions.GenericException(status))
            with mock.patch("cryptnox_cli.command.user_keys.authenticate", return_value=False), \
                    self.assertRaises(expected):
                sign(card, b"0" * 32, pin_code="1234")

    def test_info_shows_secp256k1_networks(self):
        def get_public_key(derivation, path="", compressed=True, **_):
            self.assertEqual(derivation, cryptnox_sdk_py.Derivation.CURRENT_KEY)
            self.assertFalse(path)
            return PUBLIC_KEY if compressed else UNCOMPRESSED_PUBLIC_KEY

        card = SimpleNamespace(seed_source=cryptnox_sdk_py.SeedSource.SINGLE, info={},
                               get_public_key=get_public_key)
        with mock.patch.object(info, "check"), \
                mock.patch.object(info, "is_easy_mode", return_value=False), \
                mock.patch.object(info, "get_configuration", return_value=get_default_configuration()), \
                mock.patch.object(info.BTCwallet, "get_balance", return_value=0), \
                mock.patch.object(info.eth.Api, "get_balance", return_value=0), \
                mock.patch.object(info.xrp_wallet, "get_balance", return_value=0), \
                mock.patch("web3.Web3.HTTPProvider", side_effect=ConnectionError("offline")), \
                mock.patch("builtins.print") as printed:
            self.assertEqual(info.Info.execute(card), 0)

        output = "\n".join(str(call.args[0]) for call in printed.call_args_list)
        for expected in (ADDRESS, PUBLIC_KEY, "XRP", "BNB"):
            self.assertIn(expected, output)
        self.assertEqual(output.count(ETH_ADDRESS), 2)  # ETH and BNB
        for unexpected in ("SOL", "Bad derivation type", "Error"):
            self.assertNotIn(unexpected, output)


if __name__ == "__main__":
    unittest.main()
