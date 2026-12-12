import pytest

from ciphers.base import InvalidKeyError
from ciphers.part2_transposition import ColumnarTranspositionCipher


@pytest.mark.parametrize(
    ("text", "key", "encrypted"),
    [
        ("ABCDEF", "312", "BECFAD"),
        ("ABCDEFG", "3142", "BFDAECG"),
        ("ABCDE", "aB", "ACEBD"),
        ("ABCDE", "ab", "ACEBD"),
        ("ABCDE", "aБ", "ACEBD"),
        ("Ж🙂", "3142", "🙂Ж"),
        ("", "21", ""),
        ("ABCD", "ßz", "ACBD"),
        ("ABCD", "ẞz", "ACBD"),
    ],
)
def test_text_round_trip(text: str, key: str, encrypted: str) -> None:
    cipher = ColumnarTranspositionCipher()
    assert cipher.encrypt(text, key) == encrypted
    assert cipher.decrypt(encrypted, key) == text


@pytest.mark.parametrize(
    "key",
    ["", "A", "1111", "25", "12a", "aA", "МАМА", "a b", "²¹",
     "Σς", "ßẞ", "ßß"],
)
def test_invalid_key(key: str) -> None:
    cipher = ColumnarTranspositionCipher()
    with pytest.raises(InvalidKeyError):
        cipher.validate_key(key)
    with pytest.raises(InvalidKeyError):
        cipher.encrypt("abc", key)
    with pytest.raises(InvalidKeyError):
        cipher.decrypt("abc", key)


@pytest.mark.parametrize(
    "text", ["строка  \t\r\n", "abc  \t\n", " \t\r\n", ""]
)
def test_file_preserves_trailing_whitespace(text: str) -> None:
    cipher = ColumnarTranspositionCipher()
    original = text.encode()
    encrypted = cipher.process_file_bytes(original, "3142")
    assert len(encrypted) == len(original)
    decrypted = cipher.process_file_bytes(encrypted, "3142", "decrypt")
    assert decrypted == original
