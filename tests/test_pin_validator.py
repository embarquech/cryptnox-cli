import argparse

import pytest

from cryptnox_cli.command.options.common import pin_validator


def test_ascii_digits_accepted():
    assert pin_validator("1234") == "1234"
    assert pin_validator("123456789") == "123456789"


def test_unicode_digits_rejected():
    with pytest.raises(argparse.ArgumentTypeError):
        pin_validator("١٢٣٤")
