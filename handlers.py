import asyncio
import io

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.types import BufferedInputFile, CallbackQuery, ErrorEvent, Message

from ciphers import CIPHERS, CipherError, InvalidKeyError
from keyboards import (
    CipherFSM,
    get_action_keyboard,
    get_ciphers_keyboard,
    get_key_keyboard,
)

router = Router()

INPUT_PROMPT = "Отправьте текст или файл (.txt, .csv, .log, .md)."
NEXT_INPUT_PROMPT = (
    "Отправьте текст или файл, который хотите зашифровать или расшифровать."
)
CIPHER_PROMPT = "Выберите исторический шифр."
MAX_FILE_SIZE = 1 * 1024 * 1024
MAX_RESULT_SIZE = 5 * 1024 * 1024


async def is_current_menu(cb: CallbackQuery, state: FSMContext) -> bool:
    """Проверяет, что кнопка принадлежит активному меню пользователя.

    Args:
        cb: Нажатие на кнопку в Telegram.
        state: Контекст текущей операции.

    Returns:
        True, если меню доступно и совпадает с текущим.
    """
    dat = await state.get_data()
    return (
        isinstance(cb.message, Message)
        and cb.message.message_id == dat.get("menu_id")
    )


@router.message(CommandStart())
async def cmd_start(msg: Message, state: FSMContext) -> None:
    """Приветствует пользователя и начинает новую операцию.

    Args:
        msg: Сообщение с командой /start.
        state: Контекст текущей операции.
    """
    await state.clear()
    await state.set_state(CipherFSM.waiting_for_input)
    await msg.answer(f"🏛 Исторические шифры. {INPUT_PROMPT}")


@router.message(Command("cancel"))
@router.callback_query(F.data == "action:cancel", is_current_menu)
@router.callback_query(
    CipherFSM.choosing_cipher,
    F.data == "action:back_to_input",
    is_current_menu,
)
async def cancel_handler(
    ev: Message | CallbackQuery, state: FSMContext
) -> None:
    """Убирает введённые данные и возвращает к вводу.

    Args:
        ev: Команда /cancel или нажатие кнопки.
        state: Контекст текущей операции.
    """
    await state.clear()
    await state.set_state(CipherFSM.waiting_for_input)
    if isinstance(ev, CallbackQuery):
        await ev.answer()
        await ev.message.edit_text(INPUT_PROMPT)
    else:
        await ev.answer(f"Действие отменено. {INPUT_PROMPT}")


@router.message(CipherFSM.waiting_for_input, F.text)
async def process_text_input(msg: Message, state: FSMContext) -> None:
    """Сохраняет непустой текст и открывает список шифров.

    Args:
        msg: Текстовое сообщение пользователя.
        state: Контекст текущей операции.
    """
    try:
        if not msg.text or not msg.text.strip():
            raise ValueError("Отправьте непустой текст.")
    except ValueError as error:
        await msg.answer(str(error))
        return

    menu = await msg.answer(
        CIPHER_PROMPT, reply_markup=get_ciphers_keyboard()
    )
    await state.update_data(
        input_type="text", content=msg.text, menu_id=menu.message_id
    )
    await state.set_state(CipherFSM.choosing_cipher)


@router.message(CipherFSM.waiting_for_input, F.document)
async def process_file_input(message: Message, state: FSMContext) -> None:
    """Загружает текстовый файл в память и открывает список шифров.

    Args:
        message: Сообщение Telegram с документом.
        state: Контекст текущей операции.
    """
    document = message.document
    name = document.file_name or ""
    try:
        if not name.lower().endswith((".txt", ".csv", ".log", ".md")):
            raise ValueError("Поддерживаются файлы .txt, .csv, .log и .md.")
        if (document.file_size or 0) > MAX_FILE_SIZE:
            raise ValueError("Размер исходного файла не должен превышать 1 МБ.")
        with io.BytesIO() as stream:
            await message.bot.download(document, destination=stream)
            content = stream.getvalue()
        if len(content) > MAX_FILE_SIZE:
            raise ValueError("Размер исходного файла не должен превышать 1 МБ.")
        if not content.decode("utf-8-sig").strip():
            raise ValueError("Отправьте непустой текстовый файл.")
    except UnicodeDecodeError:
        await message.answer("Сохраните файл в кодировке UTF-8.")
        return
    except ValueError as error:
        await message.answer(str(error))
        return
    except (OSError, TelegramAPIError):
        await message.answer("Не удалось скачать файл. Попробуйте ещё раз.")
        return

    menu = await message.answer(
        f"Файл {name} загружен. {CIPHER_PROMPT}",
        reply_markup=get_ciphers_keyboard(),
    )
    await state.update_data(
        input_type="file", file_name=name, content_bytes=content,
        menu_id=menu.message_id,
    )
    await state.set_state(CipherFSM.choosing_cipher)


@router.callback_query(
    CipherFSM.choosing_cipher, F.data.startswith("cipher:"), is_current_menu
)
async def choose_cipher_callback(
    callback: CallbackQuery, state: FSMContext
) -> None:
    """Запоминает выбранный шифр и показывает его операции.

    Args:
        callback: Нажатие на кнопку шифра.
        state: Контекст текущей операции.
    """
    cipher_id = callback.data.partition(":")[2]
    try:
        cipher = CIPHERS[cipher_id]
    except KeyError:
        await callback.answer("Шифр не найден.", show_alert=True)
        return
    await callback.answer()
    await callback.message.edit_text(
        f"Выбран шифр «{cipher.name}».\n{cipher.description}\n"
        "Выберите операцию.",
        reply_markup=get_action_keyboard(),
    )
    await state.update_data(cipher_id=cipher_id)
    await state.set_state(CipherFSM.choosing_action)


@router.callback_query(
    CipherFSM.choosing_action,
    F.data == "action:back_to_ciphers",
    is_current_menu,
)
async def back_to_ciphers(callback: CallbackQuery, state: FSMContext) -> None:
    """Возвращает к выбору шифра с сохранением исходного ввода.

    Args:
        callback: Нажатие кнопки «Назад» в меню операций.
        state: Контекст текущей операции.
    """
    await callback.answer()
    await callback.message.edit_text(
        CIPHER_PROMPT, reply_markup=get_ciphers_keyboard()
    )
    await state.set_state(CipherFSM.choosing_cipher)


@router.callback_query(
    CipherFSM.waiting_for_key,
    F.data == "action:back_to_action",
    is_current_menu,
)
async def back_to_action(callback: CallbackQuery, state: FSMContext) -> None:
    """Возвращает к выбору операции для текущего шифра.

    Args:
        callback: Нажатие кнопки «Назад» под запросом ключа.
        state: Контекст текущей операции.
    """
    data = await state.get_data()
    cipher = CIPHERS[data["cipher_id"]]
    await callback.answer()
    await callback.message.edit_text(
        f"Выберите операцию для шифра «{cipher.name}».",
        reply_markup=get_action_keyboard(),
    )
    await state.set_state(CipherFSM.choosing_action)


@router.callback_query(
    CipherFSM.choosing_action,
    F.data.in_({"action:encrypt", "action:decrypt"}),
    is_current_menu,
)
async def choose_action_callback(
    callback: CallbackQuery, state: FSMContext
) -> None:
    """Запрашивает ключ или сразу обрабатывает данные.

    Args:
        callback: Нажатие кнопки шифрования или расшифровки.
        state: Контекст текущей операции.
    """
    action = callback.data.partition(":")[2]
    data = await state.get_data()
    cipher = CIPHERS[data["cipher_id"]]
    await callback.answer()
    if cipher.requires_key:
        await callback.message.edit_text(
            f"Введите ключ для шифра «{cipher.name}».\n{cipher.key_hint}",
            reply_markup=get_key_keyboard(),
        )
        await state.update_data(action=action)
        await state.set_state(CipherFSM.waiting_for_key)
    else:
        await callback.message.edit_reply_markup()
        await state.update_data(action=action)
        await execute_cipher_process(callback.message, state, key="")


@router.message(CipherFSM.waiting_for_key, F.text)
async def process_key_input(message: Message, state: FSMContext) -> None:
    """Проверяет ключ и разрешает повторный ввод при ошибке.

    Args:
        message: Сообщение с ключом шифра.
        state: Контекст текущей операции.
    """
    key = message.text.strip()
    data = await state.get_data()
    cipher = CIPHERS[data["cipher_id"]]
    try:
        cipher.validate_key(key)
    except InvalidKeyError as error:
        await message.answer(f"Ошибка ключа. {error}\n{cipher.key_hint}")
        return
    await execute_cipher_process(message, state, key)


async def execute_cipher_process(
    target_message: Message, state: FSMContext, key: str
) -> None:
    """Выполняет операцию и отправляет результат пользователю.

    Args:
        target_message: Сообщение в чате, куда отправится результат.
        state: Контекст с входными данными, шифром и операцией.
        key: Проверенный ключ или пустая строка для шифра без ключа.
    """
    data = await state.get_data()
    cipher_id = data["cipher_id"]
    cipher = CIPHERS[cipher_id]
    action = data["action"]
    encrypting = action == "encrypt"
    caption = "Зашифровано" if encrypting else "Расшифровано"

    try:
        if data["input_type"] == "file":
            result = await asyncio.to_thread(
                cipher.process_file_bytes,
                data["content_bytes"],
                key,
                action,
            )
            if len(result) > MAX_RESULT_SIZE:
                await target_message.answer(
                    "Результат слишком большой для Telegram. "
                    "Уменьшите исходный файл и повторите операцию."
                )
                return
            prefix = "enc_" if encrypting else "dec_"
            output = BufferedInputFile(result, prefix + data["file_name"])
        else:
            transform = cipher.encrypt if encrypting else cipher.decrypt
            result = transform(data["content"], key)
            if len(result.encode("utf-16-le")) // 2 <= 3500:
                await target_message.answer(
                    f"✅ {caption} ({cipher.name})\n\n{result}"
                    f"\n\n{NEXT_INPUT_PROMPT}"
                )
                await state.clear()
                await state.set_state(CipherFSM.waiting_for_input)
                return
            output = BufferedInputFile(
                result.encode("utf-8"), f"result_{cipher_id}.txt"
            )
        await target_message.answer_document(
            output,
            caption=f"✅ {caption} ({cipher.name})\n\n{NEXT_INPUT_PROMPT}",
        )
    except CipherError as error:
        await target_message.answer(
            f"Ошибка обработки. {error}\n{INPUT_PROMPT}"
        )
    except TelegramAPIError:
        await target_message.answer(
            "Не удалось отправить результат. Данные сохранены, "
            "попробуйте повторить операцию."
        )
        return
    else:
        await state.clear()
        await state.set_state(CipherFSM.waiting_for_input)


@router.callback_query()
async def expired_button(callback: CallbackQuery) -> None:
    """Подтверждает нажатие на кнопку из предыдущего этапа.

    Args:
        callback: Нажатие, которое не подходит текущему состоянию.
    """
    await callback.answer("Эта кнопка устарела. Начните заново через /start.")


@router.message(CipherFSM.waiting_for_input)
async def unsupported_input(message: Message) -> None:
    """Поясняет, какие данные бот принимает.

    Args:
        message: Сообщение неподдерживаемого типа.
    """
    await message.answer(INPUT_PROMPT)


@router.message(CipherFSM.choosing_cipher)
async def unsupported_cipher_message(message: Message) -> None:
    """Подсказывает использовать кнопки выбора шифра."""
    await message.answer(
        "Используйте кнопки выбора шифра или нажмите «Назад» и /cancel."
    )


@router.message(CipherFSM.choosing_action)
async def unsupported_action_message(message: Message) -> None:
    """Подсказывает использовать кнопки выбора операции."""
    await message.answer(
        "Используйте кнопки операции или нажмите «Назад» и /cancel."
    )


@router.message(CipherFSM.waiting_for_key)
async def unsupported_key(message: Message) -> None:
    """Просит отправить ключ в виде текста.

    Args:
        message: Нетекстовое сообщение на этапе ввода ключа.
    """
    await message.answer("Введите ключ текстом или нажмите «Назад».")


@router.error(
    F.exception.func(lambda error: isinstance(error, TelegramAPIError))
)
async def telegram_error(event: ErrorEvent) -> bool:
    """Обрабатывает ошибки Telegram при выполнении обработчиков.

    Args:
        event: Обновление Telegram и возникшее исключение.

    Returns:
        True после обработки ошибки Telegram.
    """
    callback = event.update.callback_query
    message = event.update.message or (callback.message if callback else None)
    if message:
        try:
            await message.answer(
                "Не удалось выполнить запрос. Попробуйте ещё раз."
            )
        except TelegramAPIError:
            pass
    return True
