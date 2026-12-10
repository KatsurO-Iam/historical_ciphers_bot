from ciphers import CIPHERS
from keyboards import (
    get_action_keyboard,
    get_ciphers_keyboard,
    get_key_keyboard,
)


def test_cipher_keyboard_lists_registered_ciphers():
    keyboard = get_ciphers_keyboard().inline_keyboard
    callbacks = {
        button.callback_data for row in keyboard[:-1] for button in row
    }
    assert callbacks == {f"cipher:{cipher_id}" for cipher_id in CIPHERS}
    assert keyboard[-1][0].callback_data == "action:back_to_input"


def test_action_keyboard_returns_to_cipher_choice():
    keyboard = get_action_keyboard().inline_keyboard
    assert [button.callback_data for button in keyboard[0]] == [
        "action:encrypt", "action:decrypt"
    ]
    assert keyboard[1][0].callback_data == "action:back_to_ciphers"


def test_key_keyboard_returns_to_action_choice():
    keyboard = get_key_keyboard().inline_keyboard
    assert [button.callback_data for button in keyboard[0]] == [
        "action:back_to_action", "action:cancel"
    ]
