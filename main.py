import argparse
import asyncio
import logging
from pathlib import Path

from aiogram import Bot, Dispatcher
from aiogram.exceptions import TelegramAPIError
from aiogram.fsm.storage.memory import MemoryStorage, SimpleEventIsolation

from config import load_token
from handlers import router


async def main(env: Path) -> None:
    """Подключает обработчики и запускает опрос Telegram.

    Args:
        env: Путь к файлу конфигурации.

    Raises:
        ValueError: Токен отсутствует или имеет неверный формат.
        OSError: Не удалось прочитать настройки или подключиться к сети.
        TelegramAPIError: Telegram отклонил запрос при запуске.
    """
    dp = Dispatcher(
        storage=MemoryStorage(), events_isolation=SimpleEventIsolation()
    )
    dp.include_router(router)
    async with Bot(token=load_token(env)) as bot:
        await bot.delete_webhook(drop_pending_updates=True)
        await dp.start_polling(bot, close_bot_session=False)


def run() -> int:
    """Читает аргументы командной строки и запускает бота.

    Returns:
        Код завершения. Ноль при штатной остановке, один при ошибке.
    """
    prs = argparse.ArgumentParser(description="Бот исторических шифров")
    prs.add_argument("--env-file", type=Path, default=Path(".env"))
    arg = prs.parse_args()
    logging.basicConfig(level=logging.INFO)

    try:
        asyncio.run(main(arg.env_file))
    except (ValueError, OSError, TelegramAPIError) as err:
        logging.error("Не удалось запустить бота (%s).", type(err).__name__)
        logging.error("Проверьте BOT_TOKEN, путь к настройкам и сеть.")
        return 1
    except Exception as err:
        logging.error("Не удалось запустить бота (%s).", type(err).__name__)
        logging.error("Проверьте BOT_TOKEN, путь к настройкам и сеть.")
        return 1
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
