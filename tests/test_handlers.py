from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from aiogram import Bot, Dispatcher
from aiogram.fsm.context import FSMContext
from aiogram.fsm.storage.base import StorageKey
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import CallbackQuery, Chat, Message, Update, User

from handlers import (
    MAX_FILE_SIZE,
    back_to_action,
    back_to_ciphers,
    cancel_handler,
    choose_action_callback,
    choose_cipher_callback,
    process_file_input,
    process_key_input,
    process_text_input,
    router,
)
from keyboards import CipherFSM


class BotFlowTests(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.state = FSMContext(
            MemoryStorage(), StorageKey(bot_id=1, chat_id=2, user_id=3)
        )
        await self.state.set_state(CipherFSM.waiting_for_input)
        self.message = SimpleNamespace(
            text="Hello",
            answer=AsyncMock(return_value=SimpleNamespace(message_id=7)),
            answer_document=AsyncMock(),
            edit_text=AsyncMock(),
            edit_reply_markup=AsyncMock(),
        )

    def callback(self, data):
        callback = CallbackQuery.model_construct(
            id="test", chat_instance="test", data=data
        )
        object.__setattr__(callback, "message", self.message)
        object.__setattr__(callback, "answer", AsyncMock())
        return callback

    async def choose_caesar(self):
        await process_text_input(self.message, self.state)
        await choose_cipher_callback(
            self.callback("cipher:caesar"), self.state
        )

    async def test_empty_text_keeps_input_state(self):
        self.message.text = "  "
        await process_text_input(self.message, self.state)
        self.assertEqual(await self.state.get_data(), {})
        self.assertEqual(
            await self.state.get_state(), CipherFSM.waiting_for_input.state
        )

    async def test_unknown_cipher_keeps_cipher_choice(self):
        await process_text_input(self.message, self.state)
        callback = self.callback("cipher:missing")
        await choose_cipher_callback(callback, self.state)
        self.assertTrue(callback.answer.await_args.kwargs["show_alert"])
        self.assertEqual(
            await self.state.get_state(), CipherFSM.choosing_cipher.state
        )

    async def test_back_preserves_input_until_return_to_input(self):
        await self.choose_caesar()
        await choose_action_callback(
            self.callback("action:encrypt"), self.state
        )
        self.assertEqual(
            await self.state.get_state(), CipherFSM.waiting_for_key.state
        )
        await back_to_action(
            self.callback("action:back_to_action"), self.state
        )
        self.assertEqual(
            await self.state.get_state(), CipherFSM.choosing_action.state
        )
        await back_to_ciphers(
            self.callback("action:back_to_ciphers"), self.state
        )
        self.assertEqual((await self.state.get_data())["content"], "Hello")
        await cancel_handler(
            self.callback("action:back_to_input"), self.state
        )
        self.assertEqual(await self.state.get_data(), {})
        self.assertEqual(
            await self.state.get_state(), CipherFSM.waiting_for_input.state
        )

    async def test_invalid_key_can_be_retried(self):
        await self.choose_caesar()
        await choose_action_callback(
            self.callback("action:encrypt"), self.state
        )
        self.message.text = "bad"
        await process_key_input(self.message, self.state)
        self.assertIn("Ошибка ключа", self.message.answer.await_args.args[0])
        self.assertEqual(
            await self.state.get_state(), CipherFSM.waiting_for_key.state
        )
        self.message.text = "3"
        await process_key_input(self.message, self.state)
        self.assertIn("Khoor", self.message.answer.await_args.args[0])
        self.assertEqual(await self.state.get_data(), {})

    async def test_cancel_clears_pending_input(self):
        await self.choose_caesar()
        callback = self.callback("action:cancel")
        await cancel_handler(callback, self.state)
        callback.answer.assert_awaited_once()
        self.assertEqual(await self.state.get_data(), {})
        self.assertEqual(
            await self.state.get_state(), CipherFSM.waiting_for_input.state
        )

    async def test_decrypt_without_key(self):
        self.message.text = "Uryyb"
        await process_text_input(self.message, self.state)
        await choose_cipher_callback(self.callback("cipher:rot13"), self.state)
        await choose_action_callback(
            self.callback("action:decrypt"), self.state
        )
        self.assertIn("Hello", self.message.answer.await_args.args[0])

    async def test_file_round_trip_to_telegram_document(self):
        self.message.document = SimpleNamespace(
            file_name="test_file.txt", file_size=5
        )

        async def download(document, destination):
            destination.write(b"Hello")

        self.message.bot = SimpleNamespace(download=download)
        await process_file_input(self.message, self.state)
        await choose_cipher_callback(self.callback("cipher:rot13"), self.state)
        await choose_action_callback(
            self.callback("action:encrypt"), self.state
        )
        output = self.message.answer_document.await_args.args[0]
        self.assertEqual(output.filename, "enc_test_file.txt")
        self.assertEqual(output.data, b"Uryyb")

    async def test_oversized_file_is_rejected_before_download(self):
        self.message.document = SimpleNamespace(
            file_name="large.txt", file_size=MAX_FILE_SIZE + 1
        )
        self.message.bot = SimpleNamespace(download=AsyncMock())
        await process_file_input(self.message, self.state)
        self.message.bot.download.assert_not_awaited()
        self.assertEqual(await self.state.get_data(), {})

    async def test_file_with_invalid_utf8_is_rejected(self):
        self.message.document = SimpleNamespace(file_name="test.txt")

        async def download(document, destination):
            destination.write(b"\xff")

        self.message.document.file_size = 1
        self.message.bot = SimpleNamespace(download=download)
        await process_file_input(self.message, self.state)
        self.assertIn("UTF-8", self.message.answer.await_args.args[0])
        self.assertEqual(await self.state.get_data(), {})


class RoutingTests(IsolatedAsyncioTestCase):
    async def test_stale_cancel_does_not_clear_current_operation(self):
        dispatcher = Dispatcher()
        dispatcher.include_router(router)
        bot = Bot(token="1:TEST")
        self.addAsyncCleanup(bot.session.close)
        user = User(id=3, is_bot=False, first_name="User")
        chat = Chat(id=2, type="private")
        menu = Message(
            message_id=7, chat=chat, date=datetime.now(timezone.utc)
        )
        state = dispatcher.fsm.get_context(bot, chat_id=2, user_id=3)
        await state.set_state(CipherFSM.waiting_for_input)
        text = menu.model_copy(
            update={"message_id": 1, "from_user": user, "text": "Hello"}
        )
        with patch.object(
            bot.session, "make_request", new=AsyncMock(return_value=menu)
        ):
            await dispatcher.feed_update(
                bot, Update(update_id=1, message=text)
            )
            for update_id, menu_id in ((2, 6), (3, 7)):
                callback = CallbackQuery(
                    id=str(update_id),
                    from_user=user,
                    chat_instance="test",
                    message=menu.model_copy(update={"message_id": menu_id}),
                    data="action:cancel",
                )
                await dispatcher.feed_update(
                    bot, Update(update_id=update_id, callback_query=callback)
                )
                if menu_id == 6:
                    self.assertEqual(
                        (await state.get_data())["content"], "Hello"
                    )
        self.assertEqual(await state.get_data(), {})
        self.assertEqual(
            await state.get_state(), CipherFSM.waiting_for_input.state
        )
