import pytest

from ciphers import CIPHERS, InvalidKeyError


def test_caesar() -> None:
    cipher = CIPHERS["caesar"]
    text = "Hello, Привет Мир!"
    encrypted = cipher.encrypt(text, "3")
    decrypted = cipher.decrypt(encrypted, "3")
    assert decrypted == text

    with pytest.raises(InvalidKeyError):
        cipher.validate_key("abc")


def test_atbash() -> None:
    cipher = CIPHERS["atbash"]
    text = "Атбаш Шифр 123!"
    enc = cipher.encrypt(text)
    dec = cipher.decrypt(enc)
    assert dec == text


def test_polybius() -> None:
    cipher = CIPHERS["polybius"]
    text = "HELLO"
    enc = cipher.encrypt(text)
    dec = cipher.decrypt(enc)
    assert dec == "HELLO"


def test_vigenere() -> None:
    cipher = CIPHERS["vigenere"]
    text = "Attack at dawn! Атака на рассвете!"
    key = "LEMON"
    enc = cipher.encrypt(text, key)
    dec = cipher.decrypt(enc, key)
    assert dec == text

    with pytest.raises(InvalidKeyError):
        cipher.validate_key("12345")


def test_columnar() -> None:
    cipher = CIPHERS["columnar"]
    text = "COMMON_DEFENSE_PLAN"
    key = "ZEBRA"
    enc = cipher.encrypt(text, key)
    dec = cipher.decrypt(enc, key)
    assert dec == text

    assert cipher.encrypt("ABCDEF", "312") == "BECFAD"
    with pytest.raises(InvalidKeyError):
        cipher.validate_key("1111")


def test_scytale() -> None:
    cipher = CIPHERS["scytale"]
    text = "I_AM_HURT_VERY_BADLY_HELP"
    key = "4"
    enc = cipher.encrypt(text, key)
    dec = cipher.decrypt(enc, key)
    assert dec == text

    assert cipher.validate_key("100")
    with pytest.raises(InvalidKeyError):
        cipher.validate_key("101")


def test_rot13() -> None:
    cipher = CIPHERS["rot13"]
    text = "Secret Message! Ёж и ёлка."
    enc = cipher.encrypt(text)
    dec = cipher.decrypt(enc)
    assert dec == text


def test_file_bytes() -> None:
    cipher = CIPHERS["caesar"]
    raw_data = "Тестовый файл для проверки".encode("utf-8")
    enc_bytes = cipher.process_file_bytes(raw_data, "5", mode="encrypt")
    dec_bytes = cipher.process_file_bytes(enc_bytes, "5", mode="decrypt")
    assert dec_bytes == raw_data
