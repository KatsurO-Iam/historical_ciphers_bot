"""Шифры Виженера, столбцовой перестановки, Скиталы и ROT13."""

import string

from .base import BaseCipher, InvalidKeyError


def _read_columns(text: str, order: list[int]) -> str:
    """Считывает столбцы, включая заполненную часть последней строки."""
    width = len(order)
    result: list[str] = []
    for column in order:
        for index in range(column, len(text), width):
            result.append(text[index])
    return "".join(result)


def _restore_rows(text: str, order: list[int]) -> str:
    """Восстанавливает строки по столбцам в порядке ключа."""
    width = len(order)
    full_rows = len(text) // width
    extra_columns = len(text) % width
    columns = [""] * width
    offset = 0

    for column in order:
        length = full_rows
        if column < extra_columns:
            length += 1
        end = offset + length
        columns[column] = text[offset:end]
        offset = end

    result: list[str] = []
    for index in range(len(text)):
        row = index // width
        column = index % width
        result.append(columns[column][row])
    return "".join(result)


class VigenereCipher(BaseCipher):
    """Сдвигает буквы по повторяющемуся ключу.

    Символы вне русского и английского алфавитов сохраняются и не
    продвигают ключ. Если алфавиты буквы текста и буквы ключа
    различаются, буква текста сохраняется, а ключ продвигается.
    """

    name = "Шифр Виженера"
    description = "Полиалфавитный шифр со сдвигами по ключевому слову."
    requires_key = True
    key_hint = "Слово или фраза из русских и английских букв."

    RU_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
    RU_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"

    def validate_key(self, key: str) -> bool:
        """Проверяет ключ из русских и английских букв с пробелами.

        Args:
            key (str): Строка ключа.

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ пуст или содержит чужие символы.
        """
        self._normalize_key(key)
        return True

    def _normalize_key(self, key: str) -> str:
        """Проверяет буквы ключа до приведения к нижнему регистру."""
        letters = "".join(key.split())
        supported = string.ascii_letters + self.RU_LOWER + self.RU_UPPER
        if not letters or any(
            char not in supported for char in letters
        ):
            raise InvalidKeyError(
                "Ключ Виженера должен состоять из русских "
                "или английских букв."
            )
        return letters.lower()

    def _process(self, text: str, key: str, mode: str) -> str:
        """Применяет последовательность сдвигов к буквам текста.

        Args:
            text (str): Входной текст.
            key (str): Ключ, буквы которого задают сдвиги.
            mode (str): Режим encrypt или decrypt.

        Returns:
            str: Результат с сохранением регистра и знаков препинания.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        clean_key = self._normalize_key(key)
        key_index = 0
        direction = -1 if mode == "decrypt" else 1
        result: list[str] = []
        alphabets = (
            (string.ascii_lowercase, string.ascii_lowercase),
            (string.ascii_uppercase, string.ascii_lowercase),
            (self.RU_LOWER, self.RU_LOWER),
            (self.RU_UPPER, self.RU_LOWER),
        )

        for char in text:
            result_char = char
            for alphabet, key_alphabet in alphabets:
                index = alphabet.find(char)
                if index == -1:
                    continue
                key_char = clean_key[key_index % len(clean_key)]
                shift = key_alphabet.find(key_char)
                if shift >= 0:
                    index = (index + direction * shift) % len(alphabet)
                result_char = alphabet[index]
                key_index += 1
                break
            result.append(result_char)

        return "".join(result)

    def encrypt(self, text: str, key: str) -> str:
        """Шифрует текст прямыми сдвигами по ключу.

        Args:
            text (str): Исходный текст.
            key (str): Ключевое слово или фраза.

        Returns:
            str: Зашифрованный текст.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        return self._process(text, key, "encrypt")

    def decrypt(self, text: str, key: str) -> str:
        """Расшифровывает текст обратными сдвигами по ключу.

        Args:
            text (str): Зашифрованный текст.
            key (str): Ключ, использованный при шифровании.

        Returns:
            str: Расшифрованный текст.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        return self._process(text, key, "decrypt")


class ColumnarTranspositionCipher(BaseCipher):
    """Читает столбцы в порядке ключа без заполнения пустых ячеек."""

    name = "Столбцовая перестановка"
    description = (
        "Запись по строкам и чтение по столбцам в порядке ключа."
    )
    requires_key = True
    key_hint = (
        "Уникальные буквы или перестановка цифр, например "
        "КЛЮЧ или 3142."
    )

    def validate_key(self, key: str) -> bool:
        """Проверяет, что ключ однозначно задаёт порядок столбцов.

        Args:
            key (str): Уникальные буквы или перестановка цифр (3142).

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ не задаёт перестановку.
        """
        clean_key = key.strip()
        if len(clean_key) < 2:
            raise InvalidKeyError(
                "Ключ должен содержать минимум два символа."
            )

        if clean_key.isascii() and clean_key.isdecimal():
            expected = "123456789"[:len(clean_key)]
            if sorted(clean_key) == list(expected):
                return True
            raise InvalidKeyError(
                "Числовой ключ должен быть перестановкой цифр "
                "от 1 до длины ключа."
            )

        letters = {char.casefold() for char in clean_key}
        if clean_key.isalpha() and len(letters) == len(clean_key):
            return True

        raise InvalidKeyError(
            "Буквенный ключ должен состоять из уникальных букв."
        )

    def _get_column_order(self, key: str) -> list[int]:
        """Возвращает порядок чтения столбцов.

        Args:
            key (str): Проверенный ключ без крайних пробелов.

        Returns:
            list[int]: Индексы столбцов в порядке чтения.
        """
        letters = [char.casefold() for char in key]
        columns = range(len(key))
        return sorted(columns, key=lambda column: letters[column])

    def encrypt(self, text: str, key: str) -> str:
        """Записывает текст по строкам и считывает его по столбцам.

        Args:
            text (str): Исходный текст.
            key (str): Ключ, задающий порядок столбцов.

        Returns:
            str: Зашифрованный текст той же длины.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        order = self._get_column_order(key.strip())
        return _read_columns(text, order)

    def decrypt(self, text: str, key: str) -> str:
        """Восстанавливает столбцы и считывает таблицу по строкам.

        Args:
            text (str): Зашифрованный текст.
            key (str): Ключ, использованный при шифровании.

        Returns:
            str: Исходный текст, включая конечные пробельные символы.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        order = self._get_column_order(key.strip())
        return _restore_rows(text, order)


class ScytaleCipher(BaseCipher):
    """Читает столбцы слева направо без заполнения пустых ячеек."""

    name = "Шифр Скитала"
    description = "Перестановка, имитирующая намотку ленты на цилиндр."
    requires_key = True
    key_hint = "Ширина таблицы от 2 до 100, например 4."

    def validate_key(self, key: str) -> bool:
        """Проверяет допустимую ширину таблицы.

        Args:
            key (str): Строковое представление целого числа от 2 до 100.

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ не задаёт ширину от 2 до 100.
        """
        try:
            width = int(key.strip())
        except ValueError as exc:
            raise InvalidKeyError(
                "Введите целое число, например 4 или 6."
            ) from exc

        if not 2 <= width <= 100:
            raise InvalidKeyError(
                "Ширина таблицы должна быть от 2 до 100."
            )
        return True

    def encrypt(self, text: str, key: str) -> str:
        """Записывает текст по строкам и читает столбцы слева направо.

        Args:
            text (str): Исходный текст.
            key (str): Ширина таблицы от 2 до 100.

        Returns:
            str: Зашифрованный текст той же длины.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        order = list(range(int(key.strip())))
        return _read_columns(text, order)

    def decrypt(self, text: str, key: str) -> str:
        """Возвращает символы из столбцов в исходный порядок.

        Args:
            text (str): Зашифрованный текст.
            key (str): Ширина таблицы при шифровании.

        Returns:
            str: Исходный текст, включая конечные пробельные символы.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        order = list(range(int(key.strip())))
        return _restore_rows(text, order)


class Rot13Cipher(BaseCipher):
    """Шифр ROT13 со сдвигом на половину алфавита."""

    name = "Шифр ROT13"
    description = (
        "Сдвиг на 13 для латиницы и на 16 для кириллицы без ё."
    )
    requires_key = False
    key_hint = "Ключ не требуется (автоматический симметричный сдвиг)."

    RU_LOWER = "абвгдежзийклмнопрстуфхцчшщъыьэюя"
    RU_UPPER = "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"

    def validate_key(self, key: str) -> bool:
        """Принимает любой ключ, поскольку ROT13 его не использует.

        Args:
            key (str): Неиспользуемый ключ.

        Returns:
            bool: Всегда True.
        """
        return True

    def _rot(self, ch: str) -> str:
        """Сдвигает букву на половину её алфавита.

        Args:
            ch (str): Один символ текста.

        Returns:
            str: Буква после сдвига или исходный символ, включая ё и Ё.
        """
        for alphabet in (
            string.ascii_lowercase,
            string.ascii_uppercase,
            self.RU_LOWER,
            self.RU_UPPER,
        ):
            index = alphabet.find(ch)
            if index >= 0:
                shift = len(alphabet) // 2
                return alphabet[(index + shift) % len(alphabet)]
        return ch

    def encrypt(self, text: str, key: str = "") -> str:
        """Сдвигает латинские буквы на 13, а русские без ё на 16.

        Args:
            text (str): Исходный текст.
            key (str): Неиспользуемый ключ.

        Returns:
            str: Зашифрованный текст с сохранением регистра.
        """
        return "".join(self._rot(ch) for ch in text)

    def decrypt(self, text: str, key: str = "") -> str:
        """Восстанавливает текст повторным применением того же сдвига.

        Args:
            text (str): Зашифрованный текст.
            key (str): Неиспользуемый ключ.

        Returns:
            str: Расшифрованный текст.
        """
        return self.encrypt(text, key)
