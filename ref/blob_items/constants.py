"""Constants, each from the source named beside it.

EIP-4844: https://eips.ethereum.org/EIPS/eip-4844
EIP-7594 and consensus-specs Fulu: https://eips.ethereum.org/EIPS/eip-7594,
    specs/fulu/polynomial-commitments-sampling.md at consensus-specs 9d377fd5 (the commit EIP-7594 pins)
EIP-8141: https://eips.ethereum.org/EIPS/eip-8141
EIP-7976: https://eips.ethereum.org/EIPS/eip-7976 (via EIP-8141's table)
"""

# EIP-4844
BLS_MODULUS = 52435875175126190479447740508185965837690552500527637822603658699938581184513
BYTES_PER_FIELD_ELEMENT = 32
FIELD_ELEMENTS_PER_BLOB = 4096
BYTES_PER_BLOB = BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB  # 131,072
GAS_PER_BLOB = 2**17  # 131,072
VERSIONED_HASH_VERSION_KZG = b"\x01"

# consensus-specs (Deneb polynomial commitments): the generator of the multiplicative group
PRIMITIVE_ROOT_OF_UNITY = 7

# EIP-7594 / consensus-specs Fulu
FIELD_ELEMENTS_PER_CELL = 64
FIELD_ELEMENTS_PER_EXT_BLOB = 2 * FIELD_ELEMENTS_PER_BLOB  # 8,192
CELLS_PER_EXT_BLOB = FIELD_ELEMENTS_PER_EXT_BLOB // FIELD_ELEMENTS_PER_CELL  # 128
BYTES_PER_CELL = FIELD_ELEMENTS_PER_CELL * BYTES_PER_FIELD_ELEMENT  # 2,048

# EIP-8141 and EIP-7976, as EIP-8141 lists them
STANDARD_TOKEN_COST = 4
FLOOR_GAS_PER_BYTE = 64

# EIP-7918
BLOB_BASE_COST = 2**13

# This EIP (blob items)
CELLS_PER_BLOB = FIELD_ELEMENTS_PER_BLOB // FIELD_ELEMENTS_PER_CELL  # 64
FIELD_ELEMENTS_PER_ITEM = FIELD_ELEMENTS_PER_CELL  # an item is one cell
BYTES_PER_ITEM = BYTES_PER_CELL  # 2,048
GAS_PER_ITEM = GAS_PER_BLOB // CELLS_PER_BLOB  # 2,048
MAX_ITEMS_PER_TRANSACTION = CELLS_PER_BLOB  # 64
ITEM_COMMITMENT_BYTES = 48  # the commitment each item keeps in history; its versioned hash is frame data
PLACEMENT_CHALLENGE_DOMAIN = b"BLOB_ITEM_PLACEMENT_V1_R"
PLACEMENT_BATCH_DOMAIN = b"BLOB_ITEM_PLACEMENT_V1_S"

# Application convention, not protocol: 31 bytes in each field element, byte 0 zero
# (ERC-8179, ERC-BBBB, EIP-8142's USABLE_BYTES_PER_FIELD_ELEMENT)
USABLE_BYTES_PER_FIELD_ELEMENT = 31
USABLE_BYTES_PER_ITEM = USABLE_BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_ITEM  # 1,984

# The compressed G1 point at infinity, a valid KZGProof and KZGCommitment (EIP-4844 type aliases)
G1_POINT_AT_INFINITY = b"\xc0" + b"\x00" * 47
# The compressed G2 point at infinity (the BLS signature encoding, as in consensus-specs G2_POINT_AT_INFINITY)
G2_POINT_AT_INFINITY = b"\xc0" + b"\x00" * 95
