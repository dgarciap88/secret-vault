"""Generador de secretos aleatorios con `secrets` (CSPRNG del sistema) y su entropía."""

import math
import re
import secrets

LOWER, UPPER, DIGITS = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
SYMBOLS = "!#$%&*+-=?@^_."
AMBIGUOUS = set("O0Il1|")
BASE64URL = LOWER + UPPER + DIGITS + "-_"
KINDS = ("password", "hex", "token")
PRESETS = {
    "normal": {"kind": "password", "length": 16, "lower": True, "upper": True, "digits": True, "symbols": False},
    "fuerte": {"kind": "password", "length": 24, "lower": True, "upper": True, "digits": True, "symbols": True},
    "maxima": {"kind": "token", "length": 43},
}


class GenerateError(ValueError):
    pass


def rating(bits: float) -> str:
    if bits < 60:
        return "débil"
    if bits < 80:
        return "aceptable"
    if bits < 112:
        return "fuerte"
    return "muy fuerte"


def classes(options: dict) -> list[str]:
    """Grupos de caracteres elegidos, sin los ambiguos si se pide."""
    chosen = [text for key, text in (("lower", LOWER), ("upper", UPPER), ("digits", DIGITS), ("symbols", SYMBOLS))
              if options.get(key)]
    if options.get("avoid_ambiguous"):
        chosen = ["".join(c for c in text if c not in AMBIGUOUS) for text in chosen]
    return chosen


def generate(options: dict) -> dict:
    kind = options.get("kind", "password")
    if kind not in KINDS:
        raise GenerateError("tipo de secreto no válido")
    length = int(options.get("length", 0))
    if not 8 <= length <= 256:
        raise GenerateError("la longitud debe estar entre 8 y 256")
    if kind == "hex":
        return result(secrets.token_hex((length + 1) // 2)[:length], 16)
    if kind == "token":
        return result("".join(secrets.choice(BASE64URL) for _ in range(length)), len(BASE64URL))
    groups = classes(options)
    if not groups:
        raise GenerateError("elige al menos un tipo de carácter")
    if length < len(groups):
        raise GenerateError("la longitud no alcanza para un carácter de cada tipo")
    pool = "".join(groups)
    while True:  # se repite hasta que haya al menos un carácter de cada grupo (sin sesgo)
        value = "".join(secrets.choice(pool) for _ in range(length))
        if all(any(c in group for c in value) for group in groups):
            return result(value, len(pool))


def result(value: str, pool_size: int) -> dict:
    bits = round(len(value) * math.log2(pool_size), 1)
    return {"value": value, "entropy_bits": bits, "rating": rating(bits)}
