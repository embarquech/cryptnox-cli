# -*- coding: utf-8 -*-
"""
Tests for the btc sign command (Bitcoin signed messages)
"""
import base64
from types import SimpleNamespace
from unittest import mock

import cryptnox_sdk_py
import pytest

from cryptnox_cli import interactive_cli
from cryptnox_cli.command import btc
from cryptnox_cli.config import get_default_configuration
from cryptnox_cli.lib import cryptos
from cryptnox_cli.wallet.btc import encode_message_signature, message_hash, verify_message

PRIVATE_KEY = "01".rjust(64, "0")
PUBLIC_KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
ADDRESS = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"


# Made by a real card and checked with libsecp256k1
CARD_ADDRESS = "1Pk7SWzsggpNgqXtjVpJBZREhjvNxQQDBY"
CARD_SIGNATURE = "IDkSw74RbJPvXKIehQPm37NYVLtqSY42rpEkUcAMq0omVw16wDNrU0UXa5uz/t3PZnbYRIYvCEKYGl9y02Ow/6c="
CARD_MESSAGE = "Salut c'est Dan !"


def _der(digest, high_s=False):
    var_v, var_r, var_s = cryptos.ecdsa_raw_sign(digest, PRIVATE_KEY)
    if high_s:
        var_s = cryptos.N - var_s
    return bytes.fromhex(cryptos.der_encode_sig(var_v, var_r, var_s))


def test_hash_counts_bytes_not_characters():
    data = "é".encode("utf-8")
    assert message_hash("é") == cryptos.bin_dbl_sha256(b"\x18Bitcoin Signed Message:\n\x02" + data)


@pytest.mark.parametrize("high_s", [False, True])
@pytest.mark.parametrize("text", ["", "Bonjour, je m'appelle toto", "é" * 300, "a", "b", "c"])
def test_signature_recovers_public_key(text, high_s):
    digest = message_hash(text)
    signature = encode_message_signature(digest, _der(digest, high_s), PUBLIC_KEY)

    var_v, var_r, var_s = cryptos.decode_sig(signature)
    assert len(base64.b64decode(signature)) == 65
    assert var_v in (31, 32)
    assert var_s <= cryptos.N // 2
    point = cryptos.ecdsa_raw_recover(digest, (var_v, var_r, var_s))
    assert cryptos.encode_pubkey(point, "hex_compressed") == PUBLIC_KEY


def test_signature_of_other_key_is_rejected():
    digest = message_hash("text")
    with pytest.raises(ValueError):
        encode_message_signature(digest, _der(digest), cryptos.privtopub("02".rjust(64, "0") + "01"))


@pytest.mark.parametrize("source, derivation, path", [
    (cryptnox_sdk_py.SeedSource.SINGLE, cryptnox_sdk_py.Derivation.CURRENT_KEY, ""),
    (cryptnox_sdk_py.SeedSource.EXTERNAL, cryptnox_sdk_py.Derivation.DERIVE, btc.BTCwallet.PATH),
])
def test_command(source, derivation, path, capsys):
    card = SimpleNamespace(seed_source=source, get_public_key=mock.Mock(return_value=PUBLIC_KEY))
    command = btc.Btc.__new__(btc.Btc)
    command.data = SimpleNamespace(action="sign", message=["Bonjour,", "toto"])
    with mock.patch.object(btc, "get_configuration", return_value=get_default_configuration()), \
            mock.patch.object(btc, "sign", side_effect=lambda card, digest, *_, **__: _der(digest)) as sign:
        assert command._sign_message(card) == 0

    card.get_public_key.assert_called_once_with(derivation, path=path)
    assert sign.call_args.args[2] == derivation
    assert sign.call_args.kwargs["path"] == path
    output = capsys.readouterr().out
    assert ADDRESS in output
    assert "Bonjour, toto" in output
    assert "Prefix:    Bitcoin Signed Message" in output


@pytest.mark.parametrize("line, text", [
    ("btc sign Bonjour, je m'appelle toto", "Bonjour, je m'appelle toto"),
    ('btc sign "Bonjour, je m\'appelle toto"', "Bonjour, je m'appelle toto"),
    ("btc sign two  spaces help version", "two  spaces help version"),
    ('btc sign "open', '"open'),
    ("btc sign -5 degrees", "-5 degrees"),
])
@pytest.mark.parametrize("subcommand", [[], ["btc"]])
def test_interactive_line(line, text, subcommand):
    if subcommand:
        line = line[len("btc "):]
    cli = interactive_cli.InteractiveCli("0")
    cli._prepare_parser()
    cli.subcommand = subcommand
    with mock.patch("builtins.input", side_effect=[line]), \
            mock.patch.object(interactive_cli.InteractiveCli, "_prompt", ""), \
            mock.patch.object(cli, "_process") as process:
        cli._process_command()

    args = process.call_args.args[0]
    assert (args.command, args.action, args.message) == ("btc", "sign", [text])


@pytest.mark.parametrize("line", ["btc sign", "btc sign help", "btc send x 1", "sign text", "info"])
def test_other_lines_are_split_as_before(line):
    assert interactive_cli.split_message_command(line, []) is None


@pytest.mark.parametrize("line, subcommand, lines_read", [
    ("btc sign je m'appelle toto", [], 1),
    ("info it's", [], 1),
    ("eth contract add x '[", [], 2),
    ("contract add x '[", ["eth"], 2),
    ("add x '[", ["eth", "contract"], 2),
])
def test_enter_runs_the_command_except_for_contracts(line, subcommand, lines_read):
    with mock.patch("builtins.input", side_effect=[line, "]'"]) as read:
        interactive_cli.multiline_input("", lambda text: interactive_cli.accepts_multiline(text, subcommand))
    assert read.call_count == lines_read


def test_verify_card_signature():
    assert verify_message(CARD_ADDRESS, CARD_SIGNATURE, CARD_MESSAGE)
    assert not verify_message(CARD_ADDRESS, CARD_SIGNATURE, "Salut c'est Dan")
    assert not verify_message(ADDRESS, CARD_SIGNATURE, CARD_MESSAGE)


def test_verify_testnet_and_uncompressed():
    digest = message_hash("text")
    _, var_r, var_s = cryptos.decode_sig(encode_message_signature(digest, _der(digest), PUBLIC_KEY))
    results = []
    point = cryptos.decode_pubkey(PUBLIC_KEY)
    for formt, header in (("bin", 27), ("bin_compressed", 31)):
        address = cryptos.bin_to_b58check(cryptos.bin_hash160(cryptos.encode_pubkey(point, formt)), 0x6F)
        results.append([verify_message(address, cryptos.encode_sig(header + i, var_r, var_s), "text")
                        for i in (0, 1)])
    assert [sorted(result) for result in results] == [[False, True]] * 2


@pytest.mark.parametrize("address, signature", [
    (CARD_ADDRESS[:-1] + "Z", CARD_SIGNATURE),
    ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", CARD_SIGNATURE),
    ("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", CARD_SIGNATURE),
    ("", CARD_SIGNATURE),
    (CARD_ADDRESS, "not base64!"),
    (CARD_ADDRESS, "é"),
    (CARD_ADDRESS, CARD_SIGNATURE[:-4]),
])
def test_verify_rejects_malformed_input(address, signature):
    with pytest.raises(ValueError):
        verify_message(address, signature, CARD_MESSAGE)


def test_verify_explains_truncated_signature():
    with pytest.raises(ValueError, match="60 characters instead of 88"):
        verify_message(CARD_ADDRESS, CARD_SIGNATURE[:60], CARD_MESSAGE)


@pytest.mark.parametrize("header_only", [b"\x00" * 64, b"\xff" * 64])
def test_verify_out_of_range_values(header_only):
    assert not verify_message(CARD_ADDRESS, base64.b64encode(b"\x1f" + header_only).decode(), CARD_MESSAGE)


@pytest.mark.parametrize("text, expected", [(CARD_MESSAGE, "\nVALID"), ("other", "\nINVALID")])
def test_interactive_verify_needs_no_card(text, expected, capsys):
    cli = interactive_cli.InteractiveCli("0")
    line = f"btc verify {CARD_ADDRESS} {CARD_SIGNATURE} {text}"
    with mock.patch("builtins.input", side_effect=[line]), \
            mock.patch.object(interactive_cli.InteractiveCli, "_prompt", ""):
        cli._process_command()
    assert expected in capsys.readouterr().out
