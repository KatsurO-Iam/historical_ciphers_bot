from aiogram.fsm.state import State, StatesGroup
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
from aiogram.utils.keyboard import InlineKeyboardBuilder

from ciphers import CIPHERS


class CipherFSM(StatesGroup):
    """Этапы пользовательской операции.

    Attributes:
        waiting_for_input: Ожидание исходного текста или файла.
        choosing_cipher: Выбор шифра после загрузки данных.
        choosing_action: Выбор шифрования или расшифровки.
        waiting_for_key: Ожидание ключа выбранного шифра.
    """

    waiting_for_input = State()
    choosing_cipher = State()
    choosing_action = State()
    waiting_for_key = State()


def navigation_row(back: str) -> list[InlineKeyboardButton]:
    """Создаёт кнопки навигации для текущего шага.

    Args:
        back: Значение callback_data для перехода назад.

    Returns:
        Строка с кнопками «Назад» и «Отмена».
    """
    return [
        InlineKeyboardButton(text="⬅️ Назад", callback_data=back),
        InlineKeyboardButton(text="❌ Отмена", callback_data="action:cancel"),
    ]


def get_ciphers_keyboard() -> InlineKeyboardMarkup:
    """Создаёт меню доступных шифров.

    Returns:
        Клавиатура со списком шифров и возвратом к вводу данных.
    """
    bld = InlineKeyboardBuilder()
    for cid, cip in CIPHERS.items():
        bld.button(text=cip.name, callback_data=f"cipher:{cid}")
    bld.adjust(2)
    bld.row(*navigation_row("action:back_to_input"))
    return bld.as_markup()


def get_action_keyboard() -> InlineKeyboardMarkup:
    """Создаёт меню операций с выбранным шифром.

    Returns:
        Клавиатура с выбором операции и возвратом к списку шифров.
    """
    opt = [
        InlineKeyboardButton(text=label, callback_data=f"action:{action}")
        for label, action in (
            ("🔒 Зашифровать", "encrypt"),
            ("🔓 Расшифровать", "decrypt"),
        )
    ]
    return InlineKeyboardMarkup(
        inline_keyboard=[opt, navigation_row("action:back_to_ciphers")]
    )


def get_key_keyboard() -> InlineKeyboardMarkup:
    """Создаёт меню под запросом ключа.

    Returns:
        Клавиатура с возвратом к выбору операции и отменой.
    """
    return InlineKeyboardMarkup(
        inline_keyboard=[navigation_row("action:back_to_action")]
    )
