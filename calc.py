from __future__ import annotations
from math import gcd
from random import randint
import secrets
import string


LAST_ENCODED: str | None = None
encryption1: int | None = None
decryption1: int | None = None
p: int | None = None
q: int | None = None
n: int | None = None
L: int | None = None
e: int | None = None
d: int | None = None
k: int | None = None
x: int | None = None


def record_encoded(message: str) -> None:
    global LAST_ENCODED
    LAST_ENCODED = encode(message)

def use_encoded() -> None:
    if LAST_ENCODED is not None:
        print(LAST_ENCODED)

ALL_CHARACTERS: str = string.ascii_letters + string.digits + string.punctuation + " "


def encode(text: str) -> str:
    """Encode *text* into a hexadecimal string.

    Each character is converted to its ASCII ordinal value and represented
    as a two-digit hexadecimal number. The function raises ``ValueError``
    when it encounters a character that is not part of ``ALL_CHARACTERS``.

    Parameters
    ----------
    text:
        The text to be encoded.

    Returns
    -------
    str
        A hexadecimal string without separators. For example, ``"A!"``
        becomes ``"4121"``.
    """

    _validate_text(text)
    return text.encode("ascii").hex()


def decode(hex_text: str) -> str:
    """Decode a hexadecimal string produced by :func:`encode`.

    Parameters
    ----------
    hex_text:
        The hexadecimal text to decode. Its length must be even because
        every pair of digits corresponds to a single ASCII character.

    Returns
    -------
    str
        The original decoded text.
    """

    if len(hex_text) % 2:
        raise ValueError("Hexadecimal input must contain an even number of digits.")
    text = bytes.fromhex(hex_text).decode("ascii")
    _validate_text(text)
    return text


def hex_to_int(hex_text: str) -> int:
    """Convert a hexadecimal string from :func:`encode` into an integer."""

    if not hex_text:
        raise ValueError("Hexadecimal input must not be empty.")
    return int(hex_text, 16)


def encode_to_int(text: str) -> int:
    """Encode *text* and return the integer represented by its hex form."""

    return hex_to_int(encode(text))


def int_to_hex(value: int) -> str:
    """Convert a non-negative integer into the hexadecimal form used by :func:`decode`."""

    if value < 0:
        raise ValueError("Integer input must be non-negative.")
    hex_text = format(value, "x")
    if len(hex_text) % 2:
        hex_text = "0" + hex_text
    if not hex_text:
        hex_text = "00"
    return hex_text


def decode_from_int(value: int) -> str:
    """Decode text from the integer that represents its hexadecimal encoding."""

    return decode(int_to_hex(value))


def _validate_text(text: str) -> None:
    """Ensure *text* only contains characters from :data:`ALL_CHARACTERS`."""

    invalid: list[str] = [ch for ch in text if ch not in ALL_CHARACTERS]
    if invalid:
        raise ValueError(
            "Input contains unsupported characters: " + ", ".join(sorted(set(invalid)))
        )


def _interactive_demo() -> None:
    """Interactive helper for demonstrating encode/decode round-tripping."""

    global encryption1, decryption1

    try:
        message = input("Enter a message to encode: ")
    except EOFError:
        print("No input received; exiting.")
        return

    try:
        encoded = encode(message)
    except ValueError as exc:
        print(f"Error: {exc}")
        return

    record_encoded(message)
    integer_value = hex_to_int(encoded)
    generate_rsa_parameters(integer_value)

    if n is None or e is None or d is None:
        raise RuntimeError("RSA parameters were not generated correctly.")

    public_key_hex = (int_to_hex(n), int_to_hex(e))
    private_key_hex = (int_to_hex(n), int_to_hex(d))

    encryption1 = pow(integer_value, e, n)
    encryption_hex = int_to_hex(encryption1)

    print()
    print(f"Public key (n, e): ({public_key_hex[0]}, {public_key_hex[1]})")
    print()
    print(f"Private key (n, d): ({private_key_hex[0]}, {private_key_hex[1]})")
    print()
    print(f"Encoded: {encoded}")
    print()
    print(f"As integer: {integer_value}")
    print()
    print(f"Encrypted (mod n): {encryption_hex}")

    try:
        modulus_hex_input = input("Enter private key modulus n (n,d) (hex): ").strip()
        exponent_hex_input = input("Enter private key exponent d (n,d) (hex): ").strip()
    except EOFError:
        print("\nNo private key input provided; exiting.")
        return

    if not modulus_hex_input or not exponent_hex_input:
        print("\nBoth modulus and exponent inputs are required; exiting.")
        return

    def _coerce_key(value: str) -> int:
        try:
            return int(value, 16)
        except ValueError:
            # Fall back to interpreting the text as raw bytes so any input works.
            coerced = int.from_bytes(value.encode("utf-8", "replace"), "big")
            return coerced if coerced > 0 else 1

    h = _coerce_key(modulus_hex_input)
    m = _coerce_key(exponent_hex_input)

    decryption1 = pow(encryption1, m, h)
    decrypted_hex = int_to_hex(decryption1)

    try:
        decrypted_message = decode(decrypted_hex)
        decode_error: str | None = None
    except ValueError as exc:
        decrypted_message = None
        decode_error = str(exc)

    print()
    print(f"Decrypted (mod h) as integer: {decryption1}")
    print()
    print(f"Decrypted (mod h) as hex: {decrypted_hex}")
    print()
    if decrypted_message is not None:
        print(f"Decrypted message: {decrypted_message}")
    else:
        print("Decrypted message: <unable to decode>")
        print(f"Reason: {decode_error}")


SMALL_PRIMES: tuple[int, ...] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31)


def is_prime(candidate: int, rounds: int = 8) -> bool:
    if candidate < 2:
        return False
    for prime in SMALL_PRIMES:
        if candidate == prime:
            return True
        if candidate % prime == 0:
            return False

    # write candidate - 1 == 2**r * d with d odd
    d = candidate - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def random_prime(low: int, high: int) -> int:
    if low > high:
        raise ValueError("low must not exceed high")

    if low <= 2 <= high:
        return 2

    if low % 2 == 0:
        low += 1

    span = max(high - low + 1, 1)
    max_attempts = max(64, span.bit_length() * 5)

    for _ in range(max_attempts):
        candidate = secrets.randbelow(span) + low
        if candidate % 2 == 0:
            candidate += 1
        if candidate > high:
            continue
        if is_prime(candidate):
            return candidate

    if span <= 100_000:
        candidate = low
        while candidate <= high:
            if is_prime(candidate):
                return candidate
            candidate += 2

    raise ValueError("No prime found in the requested range.")


def extended_gcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def generate_rsa_parameters(min_n: int) -> None:
    """Generate RSA parameters ensuring the modulus exceeds ``min_n``."""

    global p, q, n, L, e, d, k, x

    min_n = max(min_n, 0)
    target_bits = max(min_n.bit_length() + 1, 16)
    prime_bits = max(target_bits // 2, 8)

    while True:
        low = 1 << (prime_bits - 1)
        high = (1 << prime_bits) - 1
        if low < 3:
            low = 3
        if low % 2 == 0:
            low += 1
        if low > high:
            prime_bits += 1
            continue

        try:
            p_candidate = random_prime(low, high)
        except ValueError:
            prime_bits += 1
            continue

        q_candidate: int | None = None
        for _ in range(100):
            try:
                candidate = random_prime(low, high)
            except ValueError:
                candidate = None
            if candidate is None:
                break
            if candidate != p_candidate:
                q_candidate = candidate
                break
        if q_candidate is None:
            prime_bits += 1
            continue

        n_candidate = p_candidate * q_candidate
        if n_candidate > min_n:
            p = p_candidate
            q = q_candidate
            n = n_candidate
            break

        prime_bits += 1

    L_value = (p - 1) * (q - 1)
    if L_value <= 3:
        raise ValueError("Failed to generate suitable RSA parameters.")

    L = L_value

    while True:
        x_candidate = randint(2, L - 1)
        if gcd(x_candidate, L) == 1:
            x = x_candidate
            break

    e = x
    _, inv, _ = extended_gcd(e, L)
    d_value = inv % L

    product = e * d_value
    k_value = (product - 1) // L
    if product != 1 + k_value * L:
        raise RuntimeError("Failed to compute a modular inverse for e.")

    d = d_value
    k = k_value


_interactive_demo()


__all__ = [
    "ALL_CHARACTERS",
    "encode",
    "decode",
    "hex_to_int",
    "encode_to_int",
    "int_to_hex",
    "decode_from_int",
    "LAST_ENCODED",
    "encryption1",
    "decryption1",
    "SMALL_PRIMES",
    "is_prime",
    "random_prime",
    "extended_gcd",
    "generate_rsa_parameters",
    "p",
    "q",
    "n",
    "L",
    "e",
    "d",
    "k",
    "x",
]
