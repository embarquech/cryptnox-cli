from unittest import mock

import pytest

from cryptnox_cli.command.musig2 import Musig2


class FakeConnection:
    def __init__(self):
        self.disconnected = False

    def disconnect(self):
        self.disconnected = True


class FakeCard:
    type = ord("B")

    def __init__(self, version):
        self.applet_version = version


def _command():
    cmd = Musig2.__new__(Musig2)
    cmd._debug = False
    cmd.data = mock.Mock(reader=0)
    return cmd


def test_connect_rejects_pre_v2_applet():
    connection = FakeConnection()
    card = FakeCard([1, 6, 0])
    cmd = _command()
    with mock.patch("cryptnox_cli.command.musig2.cryptnox_sdk_py.Connection",
                    return_value=connection), \
            mock.patch("cryptnox_cli.command.musig2.cryptnox_sdk_py.factory.get_card",
                       return_value=card):
        with pytest.raises(Exception, match="applet v2.0"):
            cmd._connect("Card1")
    assert connection.disconnected


def test_connect_accepts_v2_applet_before_auth():
    connection = FakeConnection()
    card = FakeCard([2, 0, 0])
    card.check_init = mock.Mock()
    card.valid_key = False
    cmd = _command()
    with mock.patch("cryptnox_cli.command.musig2.cryptnox_sdk_py.Connection",
                    return_value=connection), \
            mock.patch("cryptnox_cli.command.musig2.cryptnox_sdk_py.factory.get_card",
                       return_value=card):
        with pytest.raises(Exception, match="key is not generated"):
            cmd._connect("Card1")
    card.check_init.assert_called_once()
