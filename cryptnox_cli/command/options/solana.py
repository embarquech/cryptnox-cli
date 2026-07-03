# -*- coding: utf-8 -*-
"""
Module for Solana-specific command-line argument parsing and validation.

Every Solana subcommand is designed to run in a single invocation: the shared
``--derivation`` / ``--path`` / ``-p/--pin`` / ``--json`` flags override the
stored card configuration, which is only used as a set of defaults
(resolution order: flag -> config -> built-in default).
"""

from decimal import Decimal, InvalidOperation

import argparse
import base58
from cryptnox_sdk_py import Derivation

from .common import add_pin_option

try:
    import enums
    from wallet import solana as wallet
except ImportError:
    from ... import enums
    from ...wallet import solana as wallet


def _validate_decimal(value: str) -> Decimal:
    try:
        amount = Decimal(value)
    except InvalidOperation:
        raise argparse.ArgumentTypeError(
            f"Invalid amount: '{value}'. Please provide a valid number"
        )

    # Decimal accepts NaN/Infinity and negatives; none are valid transfer amounts.
    if not amount.is_finite():
        raise argparse.ArgumentTypeError(
            f"Invalid amount: '{value}'. Please provide a finite number"
        )
    if amount <= 0:
        raise argparse.ArgumentTypeError("Amount must be greater than 0")

    return amount


def _network_choices():
    return [e.name.lower() for e in enums.SolanaNetwork]


def _derivation_choices():
    return [d.name for d in Derivation]


def _validate(address: str) -> str:
    try:
        decoded = base58.b58decode(address)
    except ValueError:
        raise argparse.ArgumentTypeError("Not a valid Solana address")

    if len(decoded) != 32:
        raise argparse.ArgumentTypeError("Not a valid Solana address")

    return address


def _add_shared_flags(sub_parser) -> None:
    """
    Add the flags shared by every Solana subcommand.

    These override the stored configuration; when a flag is omitted the value
    falls back to the card configuration and then to a built-in default.
    """
    sub_parser.add_argument("--derivation", choices=_derivation_choices(), default=None,
                            help="Key derivation to use (default: config value, or DERIVE)")
    sub_parser.add_argument("--path", default=None,
                            help=f"Derivation path to use (default: {wallet.PATH})")
    add_pin_option(sub_parser)
    sub_parser.add_argument("--json", action="store_true",
                            help="Print the result as a single JSON object")


def _add_send(subparsers):
    sub_parser = subparsers.add_parser(
        "send", help="Build, sign and broadcast a native SOL transfer in one invocation")
    sub_parser.add_argument("address", type=_validate, help="Address where to send funds")
    sub_parser.add_argument("amount", type=_validate_decimal, help="Amount to send")
    sub_parser.add_argument("-n", "--network", choices=_network_choices(),
                            help="Network to use for transaction (default: config value)")
    sub_parser.add_argument("--endpoint",
                            help="RPC endpoint URL override (default: config value)")
    sub_parser.add_argument("-y", "--yes", action="store_true",
                            help="Skip the confirmation prompt (implied when stdin is not a TTY)")
    _add_shared_flags(sub_parser)


def _add_address(subparsers):
    sub_parser = subparsers.add_parser(
        "address", help="Derive and print the Solana address (local, no network)")
    _add_shared_flags(sub_parser)


def _add_public_key(subparsers):
    sub_parser = subparsers.add_parser(
        "public-key", help="Print the raw Ed25519 public key (local, no network)")
    _add_shared_flags(sub_parser)


def _add_config(subparsers):
    derivations = ", ".join(d.name for d in Derivation)
    networks = ", ".join(e.name.lower() for e in enums.SolanaNetwork)
    epilog = (
        "valid keys and values:\n"
        f"  derivation   {derivations}\n"
        f"  network      {networks}\n"
        "  endpoint     any RPC URL (e.g. https://api.devnet.solana.com)\n"
        "\n"
        "examples:\n"
        "  solana config                       view derivation / network / endpoint\n"
        "  solana config network               view just the configured network\n"
        "  solana config network devnet        set the network to devnet\n"
        "  solana config endpoint https://...  set the RPC URL\n"
    )
    parser = subparsers.add_parser(
        "config", help="View or edit Solana configuration (used as defaults)",
        epilog=epilog, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("key", nargs="?", type=str, default=None,
                        help="Configuration key to view or set")
    parser.add_argument("value", nargs="?", type=str, default=None,
                        help="New value for the given key")
    add_pin_option(parser)


def options(subparsers, pin_option: bool):
    # ``pin_option`` (interactive mode) is intentionally unused: -p/--pin is now
    # a shared flag on every Solana subcommand so each one runs in a single shot.
    del pin_option

    solana_sub_parser = subparsers.add_parser(enums.Command.SOLANA.value,
                                              help="Solana subcommands")

    action_sub_parser = solana_sub_parser.add_subparsers(dest="solana_action", required=True)

    _add_send(action_sub_parser)
    _add_address(action_sub_parser)
    _add_public_key(action_sub_parser)
    _add_config(action_sub_parser)
