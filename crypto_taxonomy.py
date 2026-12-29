"""
crypto_taxonomy.py: Explicit mechanism-aware cryptographic taxonomy for
OASIS PKCS#11 (SoftHSM2) and JCA (jPOS) mechanisms.
Replaces naive substring matching for CycloneDX v1.6 export and urgency scoring.
"""

from typing import Any, Dict, Tuple

# Valid CycloneDX v1.6 algorithmProperties.primitive values used here:
#   "signature", "hash", "mac", "kdf", "block-cipher", "ae", "pke", "kem", "key-agree", "other", "unknown"
# Valid CycloneDX v1.6 algorithmProperties.cryptoFunctions values used here:
#   "sign", "verify", "digest", "tag", "keyderive", "keygen", "encrypt", "decrypt"

_RSA_SIG = {
    "family": "RSA Signature",
    "cdx_primitive": "signature",
    "crypto_functions": ["sign", "verify"],
    "urgency": 1.0,
    "pqc_compliant": False,
    "replacement": "ML-DSA-65 (NIST FIPS 204)",
    "rationale": "Factoring broken by Shor's algorithm",
}
_ECDSA = {
    "family": "ECDSA Signature",
    "cdx_primitive": "signature",
    "crypto_functions": ["sign", "verify"],
    "urgency": 1.0,
    "pqc_compliant": False,
    "replacement": "ML-DSA-65 (NIST FIPS 204)",
    "rationale": "ECDLP broken by Shor's algorithm",
}
_DSA = {
    "family": "DSA Signature",
    "cdx_primitive": "signature",
    "crypto_functions": ["sign", "verify"],
    "urgency": 1.0,
    "pqc_compliant": False,
    "replacement": "ML-DSA-65 (NIST FIPS 204)",
    "rationale": "Finite-field DLP broken by Shor's algorithm",
}
_HASH_ML_DSA = {
    "family": "HashML-DSA (FIPS 204 pre-hash)",
    "cdx_primitive": "signature",
    "crypto_functions": ["sign", "verify"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (already NIST FIPS 204 compliant)",
    "rationale": "Standardized post-quantum lattice signature (pre-hash mode)",
}
_HASH_SLH_DSA = {
    "family": "HashSLH-DSA (FIPS 205 pre-hash)",
    "cdx_primitive": "signature",
    "crypto_functions": ["sign", "verify"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (already NIST FIPS 205 compliant)",
    "rationale": "Standardized post-quantum stateless hash-based signature (pre-hash mode)",
}
_HMAC_DEPRECATED = lambda fam, reason: {
    "family": fam,
    "cdx_primitive": "mac",
    "crypto_functions": ["tag"],
    "urgency": 0.8,
    "pqc_compliant": False,
    "replacement": "HMAC-SHA-384 / HMAC-SHA3-512",
    "rationale": reason,
}
_HMAC_160_BL = {
    "family": "HMAC-BLAKE2b-160",
    "cdx_primitive": "mac",
    "crypto_functions": ["tag"],
    "urgency": 0.5,
    "pqc_compliant": False,
    "replacement": "HMAC-SHA-384 / HMAC-BLAKE2b-384",
    "rationale": "160-bit output offers reduced long-term security margin",
}
_HMAC_224 = lambda fam: {
    "family": fam,
    "cdx_primitive": "mac",
    "crypto_functions": ["tag"],
    "urgency": 0.3,
    "pqc_compliant": False,
    "replacement": "HMAC-SHA-384 / HMAC-SHA3-512",
    "rationale": "224-bit output below recommended 256/384-bit target",
}
_HMAC_256 = lambda fam: {
    "family": fam,
    "cdx_primitive": "mac",
    "crypto_functions": ["tag"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (optional CNSA 2.0 hardening: HMAC-SHA-384)",
    "rationale": "Quantum-adequate symmetric MAC (>=256-bit digest)",
}
_HMAC_STRONG = lambda fam: {
    "family": fam,
    "cdx_primitive": "mac",
    "crypto_functions": ["tag"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (CNSA 2.0 compliant)",
    "rationale": "Quantum-adequate >=384-bit symmetric MAC",
}
_KDF_STRONG = {
    "family": "SHA-2 Key Derivation",
    "cdx_primitive": "kdf",
    "crypto_functions": ["keyderive"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (quantum-adequate KDF)",
    "rationale": "Hash-based KDF with >=256-bit base hash",
}
_KEYGEN_STRONG = {
    "family": "SHA-2 HMAC Key Generation",
    "cdx_primitive": "other",
    "crypto_functions": ["keygen"],
    "urgency": 0.0,
    "pqc_compliant": True,
    "replacement": "None (quantum-adequate key generation)",
    "rationale": "Symmetric key generation >=256-bit",
}
_SHA512_T_NOTE = (
    "Parameterized SHA-512/t; verify truncation length t "
    "(adequate if t >= 256, upgrade if t < 256)"
)

MECHANISM_TAXONOMY: Dict[str, Dict[str, Any]] = {
    # --- Classical Asymmetric (Shor-vulnerable -> 1.0) ---
    "RSA-2048_PKCS#1": _RSA_SIG,
    "ECDSA-P256": _ECDSA,
    "CKM_DSA_SHA256": _DSA,
    "CKM_DSA_SHA384": _DSA,
    "CKM_DSA_SHA512": _DSA,

    # --- Already NIST PQC-Compliant (FIPS 204 / FIPS 205 -> 0.0) ---
    "CKM_HASH_ML_DSA_SHA256": _HASH_ML_DSA,
    "CKM_HASH_ML_DSA_SHA384": _HASH_ML_DSA,
    "CKM_HASH_ML_DSA_SHA512": _HASH_ML_DSA,
    "CKM_HASH_SLH_DSA_SHA256": _HASH_SLH_DSA,
    "CKM_HASH_SLH_DSA_SHA384": _HASH_SLH_DSA,
    "CKM_HASH_SLH_DSA_SHA512": _HASH_SLH_DSA,

    # --- Symmetric Block Ciphers & AEAD ---
    "DES-56": {
        "family": "DES",
        "cdx_primitive": "block-cipher",
        "crypto_functions": ["encrypt", "decrypt"],
        "urgency": 0.8,
        "pqc_compliant": False,
        "replacement": "AES-256-GCM (CNSA 2.0)",
        "rationale": "56-bit key classically broken and deprecated",
    },
    "3DES-EDE-168": {
        "family": "Triple-DES",
        "cdx_primitive": "block-cipher",
        "crypto_functions": ["encrypt", "decrypt"],
        "urgency": 0.8,
        "pqc_compliant": False,
        "replacement": "AES-256-GCM (CNSA 2.0)",
        "rationale": "64-bit block (Sweet32) and deprecated",
    },
    "AES-128": {
        "family": "AES-128",
        "cdx_primitive": "block-cipher",
        "crypto_functions": ["encrypt", "decrypt"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "AES-256-GCM (CNSA 2.0)",
        "rationale": "Grover reduces effective search margin; CNSA 2.0 targets 256-bit",
    },
    "AES-256-GCM": {
        "family": "AES-256-GCM",
        "cdx_primitive": "ae",
        "crypto_functions": ["encrypt", "decrypt"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (CNSA 2.0 compliant)",
        "rationale": "128-bit post-quantum margin under Grover",
    },

    # --- Deprecated / Legacy Hashes ---
    "MD5": {
        "family": "MD5",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.8,
        "pqc_compliant": False,
        "replacement": "SHA-384 / SHA3-512 (NIST FIPS 202)",
        "rationale": "Classically broken collision resistance",
    },
    "SHA-1": {
        "family": "SHA-1",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.8,
        "pqc_compliant": False,
        "replacement": "SHA-384 / SHA3-512 (NIST FIPS 202)",
        "rationale": "Classically broken collision resistance",
    },

    # --- Legacy / Deprecated HMACs & SHA-1 KDF ---
    "CKM_GOSTR3411_HMAC": _HMAC_DEPRECATED("HMAC-GOST R 34.11-94", "Deprecated GOST R 34.11-94 hash"),
    "CKM_MD2_HMAC": _HMAC_DEPRECATED("HMAC-MD2", "Obsolete MD2 hash"),
    "CKM_MD2_HMAC_GENERAL": _HMAC_DEPRECATED("HMAC-MD2", "Obsolete MD2 hash"),
    "CKM_MD5_HMAC": _HMAC_DEPRECATED("HMAC-MD5", "Legacy MD5-based MAC"),
    "CKM_MD5_HMAC_GENERAL": _HMAC_DEPRECATED("HMAC-MD5", "Legacy MD5-based MAC"),
    "CKM_RIPEMD128_HMAC": _HMAC_DEPRECATED("HMAC-RIPEMD-128", "Deprecated 128-bit digest"),
    "CKM_RIPEMD128_HMAC_GENERAL": _HMAC_DEPRECATED("HMAC-RIPEMD-128", "Deprecated 128-bit digest"),
    "CKM_RIPEMD160_HMAC": _HMAC_DEPRECATED("HMAC-RIPEMD-160", "Legacy 160-bit digest"),
    "CKM_RIPEMD160_HMAC_GENERAL": _HMAC_DEPRECATED("HMAC-RIPEMD-160", "Legacy 160-bit digest"),
    "CKM_SHA_1_HMAC": _HMAC_DEPRECATED("HMAC-SHA-1", "Uses deprecated SHA-1"),
    "CKM_SHA_1_HMAC_GENERAL": _HMAC_DEPRECATED("HMAC-SHA-1", "Uses deprecated SHA-1"),
    "CKM_PBA_SHA1_WITH_SHA1_HMAC": {
        "family": "PBA-SHA-1 (KDF/MAC)",
        "cdx_primitive": "kdf",
        "crypto_functions": ["keyderive"],
        "urgency": 0.8,
        "pqc_compliant": False,
        "replacement": "PBKDF2-HMAC-SHA-384 / HKDF-SHA-384",
        "rationale": "Legacy SHA-1 password-based derivation",
    },

    # --- BLAKE2b HMACs ---
    "CKM_BLAKE2B_160_HMAC": _HMAC_160_BL,
    "CKM_BLAKE2B_160_HMAC_GENERAL": _HMAC_160_BL,
    "CKM_BLAKE2B_256_HMAC": _HMAC_256("HMAC-BLAKE2b-256"),
    "CKM_BLAKE2B_256_HMAC_GENERAL": _HMAC_256("HMAC-BLAKE2b-256"),
    "CKM_BLAKE2B_384_HMAC": _HMAC_STRONG("HMAC-BLAKE2b-384"),
    "CKM_BLAKE2B_384_HMAC_GENERAL": _HMAC_STRONG("HMAC-BLAKE2b-384"),
    "CKM_BLAKE2B_512_HMAC": _HMAC_STRONG("HMAC-BLAKE2b-512"),
    "CKM_BLAKE2B_512_HMAC_GENERAL": _HMAC_STRONG("HMAC-BLAKE2b-512"),

    # --- SHA-224 / SHA-512/224 / SHA3-224 ---
    "CKM_SHA224_HMAC": _HMAC_224("HMAC-SHA-224"),
    "CKM_SHA224_HMAC_GENERAL": _HMAC_224("HMAC-SHA-224"),
    "CKM_SHA3_224_HMAC": _HMAC_224("HMAC-SHA3-224"),
    "CKM_SHA3_224_HMAC_GENERAL": _HMAC_224("HMAC-SHA3-224"),
    "CKM_SHA512_224": {
        "family": "SHA-512/224",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "SHA-384 / SHA3-512 (NIST FIPS 202)",
        "rationale": "112-bit classical collision resistance",
    },
    "CKM_SHA512_224_HMAC": _HMAC_224("HMAC-SHA-512/224"),
    "CKM_SHA512_224_HMAC_GENERAL": _HMAC_224("HMAC-SHA-512/224"),
    "CKM_SHA512_224_KEY_DERIVATION": {
        "family": "SHA-512/224 Key Derivation",
        "cdx_primitive": "kdf",
        "crypto_functions": ["keyderive"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "SHA-384 / SHA-512 key derivation",
        "rationale": "224-bit derived output size",
    },
    "CKM_SHA512_224_KEY_GEN": {
        "family": "SHA-512/224 Key Generation",
        "cdx_primitive": "other",
        "crypto_functions": ["keygen"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "SHA-384 / SHA-512 key generation",
        "rationale": "224-bit key-size class",
    },

    # --- SHA-256 / SHA-512/256 / SHA3-256 ---
    "SHA-256": {
        "family": "SHA-256",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (optional CNSA 2.0 hardening: SHA-384 / SHA3-512)",
        "rationale": "Quantum-adequate 256-bit hash",
    },
    "CKM_SHA256": {
        "family": "SHA-256",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (optional CNSA 2.0 hardening: SHA-384 / SHA3-512)",
        "rationale": "Quantum-adequate 256-bit hash",
    },
    "CKM_SHA512_256": {
        "family": "SHA-512/256",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (optional CNSA 2.0 hardening: SHA-384 / SHA3-512)",
        "rationale": "Quantum-adequate 256-bit hash",
    },
    "HmacSHA256": _HMAC_256("HMAC-SHA-256"),
    "CKM_SHA256_HMAC": _HMAC_256("HMAC-SHA-256"),
    "CKM_SHA256_HMAC_GENERAL": _HMAC_256("HMAC-SHA-256"),
    "CKM_SHA3_256_HMAC": _HMAC_256("HMAC-SHA3-256"),
    "CKM_SHA3_256_HMAC_GENERAL": _HMAC_256("HMAC-SHA3-256"),
    "CKM_SHA512_256_HMAC": _HMAC_256("HMAC-SHA-512/256"),
    "CKM_SHA512_256_HMAC_GENERAL": _HMAC_256("HMAC-SHA-512/256"),
    "CKM_SHA256_KEY_DERIVATION": _KDF_STRONG,
    "CKM_SHA512_256_KEY_DERIVATION": _KDF_STRONG,
    "CKM_SHA256_KEY_GEN": _KEYGEN_STRONG,
    "CKM_SHA512_256_KEY_GEN": _KEYGEN_STRONG,

    # --- SHA-384 / SHA-512 / SHA3-384 / SHA3-512 ---
    "CKM_SHA384": {
        "family": "SHA-384",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (CNSA 2.0 compliant)",
        "rationale": "CNSA 2.0 baseline hash",
    },
    "CKM_SHA512": {
        "family": "SHA-512",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (CNSA 2.0 compliant)",
        "rationale": "512-bit hash (>=CNSA 2.0 margin)",
    },
    "CKM_SHA384_HMAC": _HMAC_STRONG("HMAC-SHA-384"),
    "CKM_SHA384_HMAC_GENERAL": _HMAC_STRONG("HMAC-SHA-384"),
    "CKM_SHA512_HMAC": _HMAC_STRONG("HMAC-SHA-512"),
    "CKM_SHA512_HMAC_GENERAL": _HMAC_STRONG("HMAC-SHA-512"),
    "CKM_SHA3_384_HMAC": _HMAC_STRONG("HMAC-SHA3-384"),
    "CKM_SHA3_384_HMAC_GENERAL": _HMAC_STRONG("HMAC-SHA3-384"),
    "CKM_SHA3_512_HMAC": _HMAC_STRONG("HMAC-SHA3-512"),
    "CKM_SHA3_512_HMAC_GENERAL": _HMAC_STRONG("HMAC-SHA3-512"),
    "CKM_SHA384_KEY_DERIVATION": _KDF_STRONG,
    "CKM_SHA512_KEY_DERIVATION": _KDF_STRONG,
    "CKM_SHA384_KEY_GEN": _KEYGEN_STRONG,
    "CKM_SHA512_KEY_GEN": _KEYGEN_STRONG,

    # --- Parameterized SHA-512/t (length t depends on call site) ---
    "CKM_SHA512_T": {
        "family": "SHA-512/t",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "Verify t >= 256 (else SHA-384 / SHA-512)",
        "rationale": _SHA512_T_NOTE,
    },
    "CKM_SHA512_T_HMAC": {
        "family": "HMAC-SHA-512/t",
        "cdx_primitive": "mac",
        "crypto_functions": ["tag"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "Verify t >= 256 (else HMAC-SHA-384)",
        "rationale": _SHA512_T_NOTE,
    },
    "CKM_SHA512_T_HMAC_GENERAL": {
        "family": "HMAC-SHA-512/t",
        "cdx_primitive": "mac",
        "crypto_functions": ["tag"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "Verify t >= 256 (else HMAC-SHA-384)",
        "rationale": _SHA512_T_NOTE,
    },
    "CKM_SHA512_T_KEY_DERIVATION": {
        "family": "SHA-512/t Key Derivation",
        "cdx_primitive": "kdf",
        "crypto_functions": ["keyderive"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "Verify t >= 256 (else SHA-384/512 KDF)",
        "rationale": _SHA512_T_NOTE,
    },
    "CKM_SHA512_T_KEY_GEN": {
        "family": "SHA-512/t Key Generation",
        "cdx_primitive": "other",
        "crypto_functions": ["keygen"],
        "urgency": 0.3,
        "pqc_compliant": False,
        "replacement": "Verify t >= 256 (else SHA-384/512 key gen)",
        "rationale": _SHA512_T_NOTE,
    },

    # --- PQCTarget Nodes ---
    "PQCTarget::AES-256-GCM": {
        "family": "AES-256-GCM (Target)",
        "cdx_primitive": "ae",
        "crypto_functions": ["encrypt", "decrypt"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (CNSA 2.0 target standard)",
        "rationale": "Target quantum-adequate AEAD cipher",
    },
    "PQCTarget::ML-DSA-65": {
        "family": "ML-DSA-65 (Target)",
        "cdx_primitive": "signature",
        "crypto_functions": ["sign", "verify"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (NIST FIPS 204 target standard)",
        "rationale": "Target post-quantum lattice signature",
    },
    "PQCTarget::SHA-384": {
        "family": "SHA-384 (Target)",
        "cdx_primitive": "hash",
        "crypto_functions": ["digest"],
        "urgency": 0.0,
        "pqc_compliant": True,
        "replacement": "None (CNSA 2.0 / FIPS 180-4 target standard)",
        "rationale": "Target CNSA 2.0 hash standard",
    },
}


def classify_mechanism(raw_name: str) -> Tuple[Dict[str, Any], bool]:
    """
    Returns (classification_dict, was_mapped).
    Unknown identifiers return urgency=None instead of silently defaulting to 0.0.
    """
    clean = raw_name.strip()
    if clean in MECHANISM_TAXONOMY:
        return MECHANISM_TAXONOMY[clean], True
    if clean.startswith("Crypto::"):
        stripped = clean[len("Crypto::"):]
        if stripped in MECHANISM_TAXONOMY:
            return MECHANISM_TAXONOMY[stripped], True
    if f"PQCTarget::{clean}" in MECHANISM_TAXONOMY:
        return MECHANISM_TAXONOMY[f"PQCTarget::{clean}"], True

    return {
        "family": "Unmapped (manual review required)",
        "cdx_primitive": "unknown",
        "crypto_functions": ["unknown"],
        "urgency": None,
        "pqc_compliant": None,
        "replacement": "Manual classification required",
        "rationale": f"Mechanism '{clean}' is not in MECHANISM_TAXONOMY",
    }, False
