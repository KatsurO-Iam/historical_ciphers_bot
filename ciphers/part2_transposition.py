"""Шифры Виженера, столбцовой перестановки, Скиталы и ROT13."""

import math
import string

from .base import BaseCipher, InvalidKeyError


class VigenereCipher(BaseCipher):
    """Сдвигает буквы по повторяющемуся ключу.

    Знаки вне русского и английского алфавитов пропускаются. Буква
    ключа из другого алфавита даёт нулевой сдвиг.
    """

    name = "Шифр Виженера"
    description = "Полиалфавитный шифр, использующий последовательность сдвигов по ключевому слову."
    requires_key = True
    key_hint = "Слово или фраза из букв (например: SECRET или КЛЮЧ)."

    RU_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
    RU_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"

    def validate_key(self, key: str) -> bool:
        """Проверяет, что ключ содержит хотя бы одну букву.

        Args:
            key (str): Строка ключа.

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ пустой или не содержит букв.
        """
        if not key or not key.strip():
            raise InvalidKeyError("Ключ шифра Виженера не может быть пустым.")
        clean_key = "".join(ch for ch in key if ch.isalpha())
        if not clean_key:
            raise InvalidKeyError("Ключ Виженера должен содержать хотя бы одну букву (латиницу или кириллицу).")
        return True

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
        self.validate_key(key)
        clean_key = [ch.lower() for ch in key if ch.isalpha()]
        key_len = len(clean_key)
        res: list[str] = []
        k_idx = 0

        for ch in text:
            if ch.lower() in string.ascii_lowercase:
                base_char = clean_key[k_idx % key_len]
                shift = (ord(base_char) - ord('a')) if base_char in string.ascii_lowercase else 0
                if mode == "decrypt":
                    shift = -shift
                base = ord('a') if ch.islower() else ord('A')
                res.append(chr((ord(ch) - base + shift) % 26 + base))
                k_idx += 1
            elif ch in self.RU_LOWER or ch in self.RU_UPPER:
                base_char = clean_key[k_idx % key_len]
                shift = self.RU_LOWER.index(base_char) if base_char in self.RU_LOWER else 0
                if mode == "decrypt":
                    shift = -shift
                alphabet = self.RU_LOWER if ch in self.RU_LOWER else self.RU_UPPER
                idx = (alphabet.index(ch) + shift) % len(alphabet)
                res.append(alphabet[idx])
                k_idx += 1
            else:
                res.append(ch)
        return "".join(res)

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
    """Записывает текст по строкам и читает столбцы в порядке ключа."""

    name = "Столбцовая перестановка"
    description = "Текст записывается в таблицу фиксированной ширины, а затем считывается по столбцам в порядке ключа."
    requires_key = True
    key_hint = "Слово-ключ из уникальных букв или числовая перестановка (например: КЛЮЧ или 3142)."

    def validate_key(self, key: str) -> bool:
        """Проверяет, что ключ однозначно задаёт порядок столбцов.

        Args:
            key (str): Уникальные буквы или перестановка цифр, например 3142.

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ короче двух символов или не задаёт перестановку.
        """
        clean_key = key.strip()
        if len(clean_key) < 2:
            raise InvalidKeyError("Ключ должен содержать минимум два символа.")

        if clean_key.isascii() and clean_key.isdecimal():
            expected = "123456789"[:len(clean_key)]
            if sorted(clean_key) == list(expected):
                return True
            raise InvalidKeyError(
                "Числовой ключ должен быть перестановкой цифр от 1 до длины ключа."
            )

        if clean_key.isalpha() and len(set(clean_key.lower())) == len(clean_key):
            return True

        raise InvalidKeyError("Буквенный ключ должен состоять из уникальных букв.")

    def _get_column_order(self, key: str) -> list[int]:
        """Возвращает порядок чтения столбцов.

        Args:
            key (str): Проверенный ключ без крайних пробелов.

        Returns:
            list[int]: Индексы столбцов с нуля в порядке сортировки ключа.
        """
        return sorted(range(len(key)), key=lambda column: key[column])

    def encrypt(self, text: str, key: str) -> str:
        """Записывает текст по строкам и считывает его по столбцам.

        Args:
            text (str): Исходный текст.
            key (str): Ключ, задающий порядок столбцов.

        Returns:
            str: Зашифрованный текст с пробелами для заполнения таблицы.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        k = key.strip()
        num_cols = len(k)
        order = self._get_column_order(k)

        num_rows = math.ceil(len(text) / num_cols)
        padded_text = text.ljust(num_rows * num_cols, " ")

        cols = [""] * num_cols
        for i, ch in enumerate(padded_text):
            col_idx = i % num_cols
            cols[col_idx] += ch

        encrypted = "".join(cols[c] for c in order)
        return encrypted

    def decrypt(self, text: str, key: str) -> str:
        """Восстанавливает столбцы и считывает таблицу по строкам.

        Args:
            text (str): Зашифрованный текст.
            key (str): Ключ, использованный при шифровании.

        Returns:
            str: Расшифрованный текст без конечных пробельных символов.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        k = key.strip()
        num_cols = len(k)
        num_rows = math.ceil(len(text) / num_cols)
        order = self._get_column_order(k)

        cols = [""] * num_cols
        pos = 0
        for col_idx in order:
            cols[col_idx] = text[pos:pos + num_rows]
            pos += num_rows

        decrypted: list[str] = []
        for r in range(num_rows):
            for c in range(num_cols):
                if r < len(cols[c]):
                    decrypted.append(cols[c][r])

        return "".join(decrypted).rstrip()


class ScytaleCipher(BaseCipher):
    """Читает столбцы таблицы слева направо. Ключ задаёт её ширину."""

    name = "Шифр Скитала"
    description = "Древнегреческий шифр перестановки с намоткой пергаментной ленты на цилиндр заданного диаметра."
    requires_key = True
    key_hint = "Ширина таблицы от 2 до 100, например 4."

    def validate_key(self, key: str) -> bool:
        """Проверяет допустимую ширину таблицы.

        Args:
            key (str): Строковое представление целого числа от 2 до 100.

        Returns:
            bool: True для допустимого ключа.

        Raises:
            InvalidKeyError: Если ключ не является целым числом в заданном диапазоне.
        """
        try:
            width = int(key.strip())
        except ValueError as exc:
            raise InvalidKeyError("Введите целое число, например 4 или 6.") from exc

        if not 2 <= width <= 100:
            raise InvalidKeyError("Ширина таблицы должна быть от 2 до 100.")
        return True

    def encrypt(self, text: str, key: str) -> str:
        """Записывает текст по строкам и читает столбцы слева направо.

        Args:
            text (str): Исходный текст.
            key (str): Ширина таблицы от 2 до 100.

        Returns:
            str: Зашифрованный текст с пробелами для заполнения таблицы.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        diameter = int(key.strip())
        num_rows = math.ceil(len(text) / diameter)
        padded = text.ljust(num_rows * diameter, " ")
        res: list[str] = []
        for c in range(diameter):
            for r in range(num_rows):
                res.append(padded[r * diameter + c])
        return "".join(res)

    def decrypt(self, text: str, key: str) -> str:
        """Возвращает символы из столбцов в исходный порядок.

        Args:
            text (str): Зашифрованный текст.
            key (str): Ширина таблицы при шифровании.

        Returns:
            str: Расшифрованный текст без конечных пробельных символов.

        Raises:
            InvalidKeyError: Если ключ недопустим.
        """
        self.validate_key(key)
        diameter = int(key.strip())
        num_rows = math.ceil(len(text) / diameter)
        padded = text.ljust(num_rows * diameter, " ")
        res: list[str] = []
        for r in range(num_rows):
            for c in range(diameter):
                res.append(padded[c * num_rows + r])
        return "".join(res).rstrip()


class Rot13Cipher(BaseCipher):
    """Шифр ROT13 (частный случай Цезаря со сдвигом 13). Ключ не требуется."""

    name = "Шифр ROT13"
    description = "Симметричный шифр со сдвигом на половину алфавита (13 латиница / 16 кириллица)."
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
            str: Буква после сдвига или исходный символ вне алфавитов, включая ё и Ё.
        """
        for alphabet in (
            string.ascii_lowercase,
            string.ascii_uppercase,
            self.RU_LOWER,
            self.RU_UPPER,
        ):
            index = alphabet.find(ch)
            if index >= 0:
                return alphabet[(index + len(alphabet) // 2) % len(alphabet)]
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
