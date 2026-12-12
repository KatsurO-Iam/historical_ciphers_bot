import pytest

from ciphers.base import InvalidKeyError
from ciphers.part2_transposition import ScytaleCipher


@pytest.mark.parametrize(
    ("text", "key", "encrypted"),
    [
        ("ABCDEF", "3", "ADBECF"),
        ("ABCDEFG", "3", "ADGBECF"),
        ("a🙂b\t!", "2", "ab!🙂\t"),
        ("Ж🙂", "100", "Ж🙂"),
        ("", "2", ""),
    ],
)
def test_text_round_trip(text: str, key: str, encrypted: str) -> None:
    cipher = ScytaleCipher()
    assert cipher.encrypt(text, key) == encrypted
    assert cipher.decrypt(encrypted, key) == text


@pytest.mark.parametrize(
    "key", ["", "  ", "-1", "1", "101", "3.5", "abc"]
)
def test_invalid_key(key: str) -> None:
    cipher = ScytaleCipher()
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
    cipher = ScytaleCipher()
    original = text.encode()
    encrypted = cipher.process_file_bytes(original, "3")
    assert len(encrypted) == len(original)
    decrypted = cipher.process_file_bytes(encrypted, "3", "decrypt")
    assert decrypted == original
