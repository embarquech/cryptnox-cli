# -*- coding: utf-8 -*-
"""
Module containing command for setting, changing and removing the wipe code
"""
import cryptnox_sdk_py

from .command import Command
from .helper import (
    security,
    ui
)

try:
    import enums
except ImportError:
    from .. import enums


class WipeCode(Command):
    """
    Command to manage the wipe code: a second PIN-shaped secret that erases
    the card when it is entered at a PIN prompt.
    """
    _name = enums.Command.WIPE_CODE.value

    def _execute(self, card: cryptnox_sdk_py.Card) -> int:
        if not hasattr(card, "set_wipe_code"):
            print("The installed cryptnox-sdk-py does not support the wipe code. Update it.")
            return -1
        if not card.applet_version or card.applet_version[0] < 2:
            print("This card does not support the wipe code (requires applet v2.0 or later).")
            return -1

        action = self.data.action or "status"
        if action == "status":
            return self._status(card)

        if not card.pin_authentication:
            print("PIN authentication is disabled. Enable it before managing the wipe code.")
            return -1

        if action == "set":
            if card.wipe_code_enabled:
                print("A wipe code is already set. It will be replaced (the current one is not needed).")
            ui.print_warning("Entering the wipe code at any PIN prompt erases the card: seed, keys, "
                             "PIN, PUK and history. It cannot be undone.")
            pin_code = security.check_pin_code(card)
            wipe_code = security.confirm_pin_code(card, "Set wipe code (4 to 9 digits): ",
                                                  "Confirm wipe code: ")
            security.process_command_with_puk(card, card.set_wipe_code, wipe_code, pin_code)
            print("Wipe code set.")
        else:
            if not card.wipe_code_enabled:
                print("No wipe code is set.")
                return 0
            pin_code = security.check_pin_code(card)
            security.process_command_with_puk(card, card.remove_wipe_code, pin_code)
            print("Wipe code removed.")

        return 0

    @staticmethod
    def _status(card) -> int:
        if not card.wipe_code_enabled:
            print("Wipe code: not set")
        elif card.pin_authentication:
            print("Wipe code: set")
        else:
            print("Wipe code: set (inactive)")
            ui.print_warning("The wipe code is INACTIVE while PIN authentication is disabled. "
                             "It will not erase the card until PIN authentication is enabled again.")
        return 0
