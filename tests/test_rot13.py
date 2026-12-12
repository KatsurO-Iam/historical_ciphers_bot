import pytest

from ciphers.base import CipherError
from ciphers.part2_transposition import Rot13Cipher


@pytest.mark.parametrize(
    ("text", "encrypted"),
    [
        ("Hello, World!", "Uryyb, Jbeyq!"),
        ("Аа Ёё Яя", "Рр Ёё Пп"),
        ("AKé🙂\t\n", "NKé🙂\t\n"),
        ("", ""),
    ],
)
def test_text_round_trip(text: str, encrypted: str) -> None:
    cipher = Rot13Cipher()
    assert cipher.encrypt(text) == encrypted
    assert cipher.decrypt(encrypted) == text


def test_key_is_ignored() -> None:
    cipher = Rot13Cipher()
    assert cipher.validate_key("!123é")
    assert cipher.encrypt("Hello", "!123é") == "Uryyb"


def test_file_round_trip() -> None:
    cipher = Rot13Cipher()
    original = "Hello, Ё🙂!  \t\r\n".encode()
    encrypted = cipher.process_file_bytes(original)
    assert encrypted == "Uryyb, Ё🙂!  \t\r\n".encode()
    decrypted = cipher.process_file_bytes(encrypted, mode="decrypt")
    assert decrypted == original


def test_rejects_non_utf8_file() -> None:
    with pytest.raises(CipherError, match="UTF-8"):
        Rot13Cipher().process_file_bytes(b"\xff")
