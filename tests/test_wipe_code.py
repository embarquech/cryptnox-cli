"""
Tests for the wipe_code command and the WipeException handling.

The card is faked.
"""
import argparse
from argparse import Namespace
from unittest import mock

import cryptnox_sdk_py
import pytest

from cryptnox_cli.command import wipe_code
from cryptnox_cli.command.btc import Btc
from cryptnox_cli.command.command import Command
from cryptnox_cli.command.decrypt import Decrypt
from cryptnox_cli.command.helper.cards import CardManager
from cryptnox_cli.command.musig2 import Musig2
from cryptnox_cli.command.options import options


class FakeCard:
    serial_number = 42
    origin = cryptnox_sdk_py.enums.Origin.ORIGINAL
    initialized = True
    valid_key = False
    pinless_enabled = False
    extended_public_key = False

    def __init__(self, version=(2, 0, 0), pin_auth=True, wipe_enabled=False):
        self.applet_version = list(version)
        self.pin_authentication = pin_auth
        self.wipe_code_enabled = wipe_enabled
        self.set_wipe_code = mock.Mock()
        self.remove_wipe_code = mock.Mock()

    def user_key_enabled(self, _):
        raise NotImplementedError


def run(card, action, capsys):
    """Run the command with PIN/PUK prompts stubbed. Returns (result, output, pin prompt mock)."""
    sec = wipe_code.security
    with mock.patch.object(sec, "check_pin_code", return_value="1234") as pin, \
            mock.patch.object(sec, "confirm_pin_code", return_value="9999"), \
            mock.patch.object(sec, "process_command_with_puk",
                              side_effect=lambda c, fn, *a: fn(*a, puk="000000000000")):
        result = wipe_code.WipeCode(Namespace(action=action), cards=mock.Mock())._execute(card)
    return result, capsys.readouterr().out, pin


# --- guards -------------------------------------------------------------------

def test_old_sdk_without_wipe_api_is_rejected(capsys):
    card = FakeCard()
    del card.set_wipe_code
    result, out, _ = run(card, "status", capsys)
    assert result == -1 and "Update it" in out


@pytest.mark.parametrize("version", [(1, 6, 0), ()])
def test_pre_v2_applet_is_rejected(version, capsys):
    result, out, _ = run(FakeCard(version=version), "set", capsys)
    assert result == -1 and "applet v2.0" in out


@pytest.mark.parametrize("action", ["set", "remove"])
def test_set_and_remove_need_pin_auth(action, capsys):
    card = FakeCard(pin_auth=False, wipe_enabled=True)
    result, out, pin = run(card, action, capsys)
    assert result == -1 and "PIN authentication is disabled" in out
    assert not pin.called
    card.set_wipe_code.assert_not_called()
    card.remove_wipe_code.assert_not_called()


# --- status -------------------------------------------------------------------

@pytest.mark.parametrize("action", ["status", None])
def test_status_not_set(action, capsys):
    result, out, pin = run(FakeCard(), action, capsys)
    assert result == 0 and "Wipe code: not set" in out
    assert not pin.called


def test_status_set(capsys):
    result, out, _ = run(FakeCard(wipe_enabled=True), "status", capsys)
    assert result == 0
    assert "Wipe code: set (inactive)" not in out
    assert "Wipe code: set" in out
    assert "INACTIVE" not in out


def test_status_set_but_inactive_without_pin_auth(capsys):
    result, out, _ = run(FakeCard(pin_auth=False, wipe_enabled=True), "status", capsys)
    assert result == 0 and "Wipe code: set (inactive)" in out and "INACTIVE" in out


# --- set / remove -------------------------------------------------------------

def test_set_sends_wipe_code_pin_and_puk(capsys):
    card = FakeCard()
    result, out, _ = run(card, "set", capsys)
    assert result == 0 and "Wipe code set." in out
    card.set_wipe_code.assert_called_once_with("9999", "1234", puk="000000000000")


def test_set_replacing_existing_code_warns(capsys):
    card = FakeCard(wipe_enabled=True)
    result, out, _ = run(card, "set", capsys)
    assert result == 0 and "already set" in out
    card.set_wipe_code.assert_called_once()


def test_remove_sends_pin_and_puk(capsys):
    card = FakeCard(wipe_enabled=True)
    result, out, _ = run(card, "remove", capsys)
    assert result == 0 and "Wipe code removed." in out
    card.remove_wipe_code.assert_called_once_with("1234", puk="000000000000")


def test_remove_when_not_set_is_noop(capsys):
    card = FakeCard()
    result, out, pin = run(card, "remove", capsys)
    assert result == 0 and "No wipe code is set." in out
    assert not pin.called
    card.remove_wipe_code.assert_not_called()


# --- card list flag -----------------------------------------------------------

@pytest.mark.parametrize("pin_auth, expected", [(True, "wipe code"), (False, "wipe code (inactive)")])
def test_printable_flags_shows_wipe_code(pin_auth, expected):
    assert expected in CardManager.printable_flags(FakeCard(pin_auth=pin_auth, wipe_enabled=True))


def test_printable_flags_hides_wipe_code_when_unset_or_unsupported():
    card = FakeCard()
    assert not any("wipe" in f for f in CardManager.printable_flags(card))
    del card.wipe_code_enabled  # SDK without wipe support
    assert not any("wipe" in f for f in CardManager.printable_flags(card))


# --- Command.run_execute exception handling -----------------------------------

class Raising(Command):
    _name = "raising"

    def __init__(self, error, cards):
        super().__init__(Namespace(), cards)
        self.error = error

    def _execute(self, card):
        raise self.error


WIPED = cryptnox_sdk_py.exceptions.WipeException("Duress wipe: the card erased itself")


def assert_neutral(out):
    assert "The card was reset." in out
    assert "wipe" not in out.lower() and "duress" not in out.lower() and "erased" not in out.lower()


def test_wipe_exception_drops_card_and_prints_neutral_reset(capsys):
    cards = mock.MagicMock()
    assert Raising(WIPED, cards).run_execute(FakeCard()) == -1
    cards.__delitem__.assert_called_once_with(42)
    assert_neutral(capsys.readouterr().out)


@pytest.mark.parametrize("action", ["address", "sign", "send"])
def test_musig2_wipe_prints_neutral_reset(action, capsys):
    command = Musig2(Namespace(action=action, verbose=False))
    with mock.patch.object(Musig2, f"_{action}", side_effect=WIPED):
        assert command.execute() == -1
    assert_neutral(capsys.readouterr().out)


def test_btc_send_wipe_prints_neutral_reset(capsys):
    card = mock.MagicMock(serial_number=42, type=ord("B"))
    data = Namespace(action="send", address="addr", amount=0.1, fees=1, network="testnet")
    with mock.patch("cryptnox_cli.command.btc.get_configuration", return_value={
            "btc": {"derivation": "CURRENT_KEY", "endpoint": "https://blkhub.net/api/", "network": "testnet"}}), \
            mock.patch("cryptnox_cli.command.btc.BTCwallet") as wallet, \
            mock.patch("cryptnox_cli.command.btc.BlkHubApi"), \
            mock.patch.object(Btc, "_check"), \
            mock.patch("cryptnox_cli.command.btc.sign", side_effect=WIPED):
        wallet.PATH = "m"
        wallet.return_value.data_hash = [b"0" * 32]
        assert Btc(data, mock.MagicMock()).run_execute(card) == -1
    assert_neutral(capsys.readouterr().out)


@pytest.mark.parametrize("failing", ["verify_pin", "decrypt"])
def test_decrypt_wipe_prints_neutral_reset(failing, capsys):
    card = mock.MagicMock(serial_number=42)
    getattr(card, failing).side_effect = WIPED
    data = Namespace(mode="symmetric", pubkey="", data="", pin="000000000")
    assert Decrypt(data, mock.MagicMock()).run_execute(card) == -1
    assert_neutral(capsys.readouterr().out)


# --- CLI parser ---------------------------------------------------------------

def make_parser():
    parser = argparse.ArgumentParser()
    options.add(parser)
    return parser


@pytest.mark.parametrize("argv, expected", [
    (["wipe_code"], "status"),
    (["wipe_code", "set"], "set"),
    (["wipe_code", "remove"], "remove"),
])
def test_parser_actions(argv, expected):
    assert make_parser().parse_args(argv).action == expected


def test_parser_rejects_unknown_action():
    with pytest.raises(SystemExit):
        make_parser().parse_args(["wipe_code", "bogus"])
