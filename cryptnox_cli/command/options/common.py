# -*- coding: utf-8 -*-
"""
Module for common argument parsing utilities and validation functions
used across different command-line options and subcommands.
"""

import argparse
import re
import sys


def warn_if_pin_on_cmdline(args) -> None:
    """
    Warn when a PIN was supplied via the --pin option instead of the prompt.

    A PIN passed as an argument is echoed on screen and kept in history (the OS
    shell's, or the interactive REPL's), and for a non-interactive call it is
    also visible in the process list — none of which we can wipe. Called from
    both entry points (main and the REPL) so the warning fires either way.
    """
    if getattr(args, "pin", None):
        print("WARNING: --pin exposes your PIN on screen and in command history. "
              "Use the interactive prompt instead.", file=sys.stderr)


def add_pin_option(sub_parser):
    sub_parser.add_argument("-p", "--pin", nargs=1, type=pin_validator,
                            help="INSECURE: pass the PIN on the command line. It becomes "
                                 "visible in the process list and shell history. Prefer the "
                                 "interactive prompt.")


def add_config_sub_parser(sub_parser, crypto_currency: str) -> None:
    """
    Add config subparser

    :param sub_parser: Parser object to be added to
    :param crypto_currency: Name of the cryptocurrency
    :return: None
    """
    parser = sub_parser.add_parser("config",
                                   help=f"View or edit {crypto_currency} "
                                   "configuration")
    parser.add_argument("key", nargs="?", type=str, default=None,
                        help="Define key to use")
    parser.add_argument("value", nargs="?", type=str, default=None,
                        help="Define a new value for the given section "
                             "and key")


def pin_validator(value: str):
    """
    Checks if pin is in correct format.

    :param str value: Pin to check if valid
    :return: Given value
    :raises argparse.ArgumentTypeError: When value is not valid
    """
    pattern = re.compile(r"^[0-9]{4,9}$")

    if not pattern.match(value):
        raise argparse.ArgumentTypeError("ERROR when input the PIN code, "
                                         "must be between 4 and 9 digits.")

    return value
