import os
from pathlib import Path

from dotenv import load_dotenv


def load_token(env: Path) -> str:
    """Загружает токен Telegram из окружения или файла.

    Args:
        env: Путь к файлу с переменными окружения.

    Returns:
        Токен бота без окружающих пробелов.

    Raises:
        ValueError: Переменная BOT_TOKEN отсутствует или пуста.
        OSError: Файл конфигурации не удалось прочитать.
    """
    load_dotenv(env, encoding="utf-8")
    tok = os.getenv("BOT_TOKEN", "").strip()
    if not tok:
        raise ValueError("Укажите BOT_TOKEN в окружении или файле настроек.")
    return tok
