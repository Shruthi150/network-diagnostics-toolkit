"""RFC 1071 16-bit one's complement Internet checksum."""

from __future__ import annotations


def internet_checksum(data: bytes) -> int:
    """Compute the 16-bit one's complement Internet checksum (RFC 1071).

    The input bytes are grouped into 16-bit big-endian words and summed.
    If the length is odd, a trailing zero byte is padded on the right.
    Any overflow beyond 16 bits is folded back into the lower 16 bits,
    and the final result is bitwise-inverted.
    """
    if len(data) % 2 == 1:
        data = data + b"\x00"

    total = 0
    for idx in range(0, len(data), 2):
        word = (data[idx] << 8) | data[idx + 1]
        total += word

    # Fold 32-bit sum to 16 bits (handles double carry as well)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF


def verify_checksum(data: bytes) -> bool:
    """Return True if ``data`` contains a valid RFC 1071 checksum.

    When the checksum field is included in ``data``, summing all 16-bit
    words yields 0xFFFF, whose one's complement is 0x0000.
    """
    return internet_checksum(data) == 0
