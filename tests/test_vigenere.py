import pytest

from ciphers.base import InvalidKeyError
from ciphers.part2_transposition import VigenereCipher


@pytest.mark.parametrize(
    ("text", "key", "encrypted"),
    [
        ("Attack at dawn!", "LEMON", "Lxfopv ef rnhr!"),
        ("ЕёЯя", "б", "ЁжАа"),
        ("AЖB", "b", "BЖC"),
        ("AЖA", " b в ", "BИB"),
        ("AKé🙂B", "BC", "BKé🙂D"),
        ("", "LEMON", ""),
    ],
)
def test_text_round_trip(text: str, key: str, encrypted: str) -> None:
    cipher = VigenereCipher()
    assert cipher.encrypt(text, key) == encrypted
    assert cipher.decrypt(encrypted, key) == text


@pytest.mark.parametrize(
    "key", ["", " \t", "é", "K", "Aé", "Ω", "abc1"]
)
def test_invalid_key(key: str) -> None:
    cipher = VigenereCipher()
    with pytest.raises(InvalidKeyError):
        cipher.validate_key(key)
    with pytest.raises(InvalidKeyError):
        cipher.encrypt("abc", key)
    with pytest.raises(InvalidKeyError):
        cipher.decrypt("abc", key)


def test_file_round_trip() -> None:
    cipher = VigenereCipher()
    original = "AKБ🙂\r\n \t\n".encode()
    encrypted = cipher.process_file_bytes(original, "bв")
    assert encrypted == "BKГ🙂\r\n \t\n".encode()
    decrypted = cipher.process_file_bytes(encrypted, "bв", "decrypt")
    assert decrypted == original
