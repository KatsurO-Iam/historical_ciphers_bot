"""Публичные классы и реестр исторических шифров."""

from .base import BaseCipher, CipherError, InvalidKeyError
from .part1_substitution import (
    CaesarCipher,
    AtbashCipher,
    PolybiusCipher,
)
from .part2_transposition import (
    VigenereCipher,
    ColumnarTranspositionCipher,
    ScytaleCipher,
    Rot13Cipher
)

CIPHERS = {
    "caesar": CaesarCipher(),
    "atbash": AtbashCipher(),
    "polybius": PolybiusCipher(),
    "vigenere": VigenereCipher(),
    "columnar": ColumnarTranspositionCipher(),
    "scytale": ScytaleCipher(),
    "rot13": Rot13Cipher(),
}

__all__ = [
    "BaseCipher",
    "CipherError",
    "InvalidKeyError",
    "CaesarCipher",
    "AtbashCipher",
    "PolybiusCipher",
    "VigenereCipher",
    "ColumnarTranspositionCipher",
    "ScytaleCipher",
    "Rot13Cipher",
    "CIPHERS"
]
