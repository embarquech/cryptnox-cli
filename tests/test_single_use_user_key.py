from unittest import mock

from cryptnox_cli.command.helper import security


class FakeCard:
    open = False
    valid_key = True
    pin_authentication = True

    def __init__(self, version):
        self.applet_version = version

    def check_init(self):
        pass


def run_check(card, multi_step=False):
    with mock.patch.object(security.user_keys, "authenticate", return_value=True) as user_key, \
            mock.patch.object(security, "check_pin_code", return_value="1234") as pin:
        assert security.check(card, multi_step=multi_step)
    return user_key.called, pin.called


def test_v2_card_uses_pin_for_multi_command_flows():
    assert run_check(FakeCard([2, 0, 0]), multi_step=True) == (False, True)


def test_v2_card_single_command_keeps_user_key():
    assert run_check(FakeCard([2, 0, 0])) == (True, False)


def test_v2_card_without_pin_auth_falls_back_to_user_key():
    card = FakeCard([2, 0, 0])
    card.pin_authentication = False
    assert run_check(card) == (True, False)


def test_v1_card_keeps_user_key_login():
    assert run_check(FakeCard([1, 6, 0])) == (True, False)


# --- single_use_user_key() ---------------------------------------------------

def test_single_use_by_applet_version():
    assert security.single_use_user_key(FakeCard([2, 0, 0]))
    assert security.single_use_user_key(FakeCard([3, 1, 0]))
    assert not security.single_use_user_key(FakeCard([1, 6, 0]))
    assert not security.single_use_user_key(FakeCard(None))
    assert not security.single_use_user_key(FakeCard([]))


# --- Seed._get_pin_code(multi_step=...) ---------------------------------------

def run_seed_pin(card, multi_step):
    from cryptnox_cli.command import seed
    with mock.patch.object(seed.user_keys, "authenticate", return_value=True) as user_key, \
            mock.patch.object(seed.security, "check_pin_code", return_value="1234") as pin:
        code = seed.Seed._get_pin_code(card, multi_step=multi_step)
    return code, user_key.called, pin.called


def test_seed_multi_step_on_v2_card_asks_pin():
    assert run_seed_pin(FakeCard([2, 0, 0]), True) == ("1234", False, True)


def test_seed_multi_step_on_v2_card_without_pin_auth_uses_user_key():
    card = FakeCard([2, 0, 0])
    card.pin_authentication = False
    assert run_seed_pin(card, True) == ("", True, False)


def test_seed_multi_step_on_v1_card_uses_user_key():
    assert run_seed_pin(FakeCard([1, 6, 0]), True) == ("", True, False)


def test_seed_single_step_on_v2_card_uses_user_key():
    assert run_seed_pin(FakeCard([2, 0, 0]), False) == ("", True, False)
