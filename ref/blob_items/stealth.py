"""The stealth-payment case: an ERC-8441 ciphertext carried as one item.

ERC-BBBB (in the pq-stealth-scheme5-public repository) lays a 1,568-byte ML-KEM-1024 ciphertext over 51
field elements, 31 bytes each with byte 0 zero, and the 13 bytes after it zero. As an item it takes the
same 51 field elements followed by 13 zero field elements, which is `bytes_to_item(ct)`.
"""

from .constants import USABLE_BYTES_PER_FIELD_ELEMENT, VERSIONED_HASH_VERSION_KZG
from .commitment import item_versioned_hash
from .encoding import Item, bytes_to_item, item_to_bytes
from .frames import Frame, item_frame

CIPHERTEXT_BYTES = 1568  # ML-KEM-1024 (FIPS 203)
EPK_BYTES = 33  # compressed secp256k1
CIPHERTEXT_FIELD_ELEMENTS = -(-CIPHERTEXT_BYTES // USABLE_BYTES_PER_FIELD_ELEMENT)  # 51

CALLDATA_FORM_BYTES = EPK_BYTES + CIPHERTEXT_BYTES  # 1,601, ERC-8441
BLOB_FORM_BYTES = EPK_BYTES + 32 + 2  # 67, ERC-BBBB
ITEM_FORM_BYTES = EPK_BYTES + 32  # 65, this example


def ciphertext_to_item(ct: bytes) -> Item:
    if len(ct) != CIPHERTEXT_BYTES:
        raise ValueError("an ML-KEM-1024 ciphertext is 1,568 bytes")
    return bytes_to_item(ct)


def item_to_ciphertext(item: Item) -> bytes:
    return item_to_bytes(item, CIPHERTEXT_BYTES)


def payment_item_frame(item_vh: bytes) -> Frame:
    """The payment's item frame. The transaction's other frames are EIP-8141's: a proof frame and a
    VERIFY frame for the sender, a SENDER frame paying the stealth address, and a SENDER frame calling
    the ERC-5564 Announcer with the item form below."""
    return item_frame([item_vh])


def item_form(epk: bytes, item_vh: bytes) -> bytes:
    if len(epk) != EPK_BYTES or len(item_vh) != 32 or item_vh[:1] != VERSIONED_HASH_VERSION_KZG:
        raise ValueError("expected a 33-byte epk and a version-1 item versioned hash")
    return epk + item_vh


def parse_ephemeral_pub_key(e: bytes) -> tuple:
    """Which form an ERC-8441 announcement is, by length, as ERC-BBBB Section 4 does for two of them."""
    if len(e) == CALLDATA_FORM_BYTES:
        return ("calldata", e[:33], e[33:])
    if len(e) == BLOB_FORM_BYTES and e[33:34] == VERSIONED_HASH_VERSION_KZG:
        return ("blob", e[:33], e[33:65], int.from_bytes(e[65:67], "big"))
    if len(e) == ITEM_FORM_BYTES and e[33:34] == VERSIONED_HASH_VERSION_KZG:
        return ("item", e[:33], e[33:65])
    return ("skip",)


def scan_item_form(e: bytes, block_items: list) -> tuple:
    """Find an item-form announcement's ciphertext among the items of the same block.

    `block_items` are the block's items as read back from its item blobs. This scanner recomputes each
    item's versioned hash, so it can take the items from any source, e.g., an archive or the sender
    once the blob is pruned. Within the retention window a scanner can instead check each cell against
    its blob commitment with the cell's proof, which the block's placement check ties to the item.
    """
    form = parse_ephemeral_pub_key(e)
    if form[0] != "item":
        return ("skip",)
    _, epk, vh = form
    for item in block_items:
        if item_versioned_hash(item) == vh:
            return ("found", epk + item_to_ciphertext(item))
    return ("skip",)
