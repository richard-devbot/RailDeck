"""Pure-Python RFC 8032 Ed25519 signing and verification (zero external dependencies).

Scalar multiplication uses a fixed 256-iteration branchless Montgomery ladder with
arithmetic conditional swaps to eliminate secret-dependent Python control-flow
branching. Note that Python's arbitrary-precision big-integer arithmetic is not
hardware constant-time; deployments requiring hardware side-channel resistance
should delegate signing to a native constant-time library or HSM.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

# RFC 8032 Section 5.1 Ed25519 curve parameters (twisted Edwards over GF(2^255 - 19)).
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_TWO_D = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)

type _Point = tuple[int, int, int, int]
_NEUTRAL: _Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == (-u) % _P:
        x = (x * _I) % _P
    elif vx2 != u:
        return None
    # RFC 8032 Section 5.1.3: x = 0 with sign bit 1 is invalid encoding.
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _make_base_point() -> _Point:
    by = (4 * pow(5, _P - 2, _P)) % _P
    bx = _recover_x(by, 0)
    assert bx is not None
    return (bx, by, 1, (bx * by) % _P)


_BASE: _Point = _make_base_point()


def _point_add(p1: _Point, p2: _Point) -> _Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _TWO_D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _cswap(bit: int, p0: _Point, p1: _Point) -> tuple[_Point, _Point]:
    mask = -(bit & 1)
    x0, y0, z0, t0 = p0
    x1, y1, z1, t1 = p1
    dx = (x0 ^ x1) & mask
    dy = (y0 ^ y1) & mask
    dz = (z0 ^ z1) & mask
    dt = (t0 ^ t1) & mask
    return (
        (x0 ^ dx, y0 ^ dy, z0 ^ dz, t0 ^ dt),
        (x1 ^ dx, y1 ^ dy, z1 ^ dz, t1 ^ dt),
    )


def _point_mul(scalar: int, pt: _Point) -> _Point:
    r0: _Point = _NEUTRAL
    r1: _Point = pt
    swap = 0
    for i in range(255, -1, -1):
        bit = (scalar >> i) & 1
        swap ^= bit
        r0, r1 = _cswap(swap, r0, r1)
        swap = bit
        r1 = _point_add(r0, r1)
        r0 = _point_add(r0, r0)
    r0, r1 = _cswap(swap, r0, r1)
    return r0


def _point_encode(pt: _Point) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    ax = (x * z_inv) % _P
    ay = (y * z_inv) % _P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _point_decode(data: bytes) -> _Point | None:
    if len(data) != 32:
        return None
    raw = int.from_bytes(data, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _expand_seed(seed: bytes) -> tuple[int, bytes, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    public_bytes = _point_encode(_point_mul(scalar, _BASE))
    return scalar, prefix, public_bytes


def key_id_from_public_bytes(public_bytes: bytes) -> str:
    """Return deterministic `ed25519:<sha256[:16]>` key fingerprint."""
    return f"ed25519:{hashlib.sha256(public_bytes).hexdigest()[:16]}"


def _is_neutral(pt: _Point) -> bool:
    x, y, z, _ = pt
    return (x % _P) == 0 and ((y - z) % _P) == 0


def _is_small_order(pt: _Point) -> bool:
    """Return True iff `pt` is a small-order torsion point (order 1, 2, 4, or 8)."""
    p2 = _point_add(pt, pt)
    p4 = _point_add(p2, p2)
    p8 = _point_add(p4, p4)
    return _is_neutral(p8)


def _point_mul_public(scalar: int, pt: _Point) -> _Point:
    """Double-and-add scalar multiplication for public verification checks (non-secret scalar)."""
    result: _Point = _NEUTRAL
    addend: _Point = pt
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _is_prime_order(pt: _Point) -> bool:
    """Return True iff `pt` lies strictly in the prime-order-L subgroup."""
    return not _is_neutral(pt) and _is_neutral(_point_mul_public(_L, pt))


def verify_signature(public_key_hex: str, msg: bytes, sig: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte hex public key."""
    if len(sig) != 64:
        return False
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
    except ValueError:
        return False
    if len(pub_bytes) != 32:
        return False
    pub_pt = _point_decode(pub_bytes)
    r_bytes = sig[:32]
    r_pt = _point_decode(r_bytes)
    if pub_pt is None or r_pt is None:
        return False
    if _is_small_order(pub_pt) or not _is_prime_order(pub_pt) or _is_small_order(r_pt):
        return False
    s = int.from_bytes(sig[32:], "little")
    # Strict non-malleability check required by RFC 8032 Section 5.1.7.
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + msg).digest(), "little") % _L
    lhs = _point_encode(_point_mul(s, _BASE))
    rhs = _point_encode(_point_add(r_pt, _point_mul(k, pub_pt)))
    return hmac.compare_digest(lhs, rhs)


class Ed25519KeyPair:
    """RFC 8032 Ed25519 key pair backed by a 32-byte seed."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 32:
            raise ValueError(f"Ed25519 seed must be exactly 32 bytes, got {len(seed)}")
        self._seed = bytes(seed)
        self._scalar, self._prefix, self._public_bytes = _expand_seed(self._seed)

    @classmethod
    def generate(cls) -> Ed25519KeyPair:
        """Generate a fresh cryptographically secure Ed25519 key pair."""
        return cls(os.urandom(32))

    @classmethod
    def from_seed(cls, seed_bytes: bytes) -> Ed25519KeyPair:
        """Construct an Ed25519 key pair deterministically from a 32-byte seed."""
        return cls(seed_bytes)

    @property
    def public_key_hex(self) -> str:
        """Return the 64-character lowercase hexadecimal public key."""
        return self._public_bytes.hex()

    @property
    def key_id(self) -> str:
        """Return deterministic key fingerprint `ed25519:<sha256[:16]>`."""
        return key_id_from_public_bytes(self._public_bytes)

    def sign(self, msg: bytes) -> bytes:
        """Produce a deterministic 64-byte RFC 8032 Ed25519 signature over `msg`."""
        r = int.from_bytes(hashlib.sha512(self._prefix + msg).digest(), "little") % _L
        r_bytes = _point_encode(_point_mul(r, _BASE))
        k_in = r_bytes + self._public_bytes + msg
        k = int.from_bytes(hashlib.sha512(k_in).digest(), "little") % _L
        s = (r + k * self._scalar) % _L
        return r_bytes + s.to_bytes(32, "little")

    def verify(self, msg: bytes, sig: bytes) -> bool:
        """Verify a 64-byte signature against this key pair's public key."""
        return verify_signature(self.public_key_hex, msg, sig)

    def save_private_key(self, path: Path | str) -> Path:
        """Atomically persist private key JSON with private 0600 / user-ACL permissions."""
        from raildeck.kernel.os_compat import (
            atomic_write_bytes,
            reject_symlink_or_foreign_owner,
            set_private_dir,
            set_private_file,
        )

        target = Path(path)
        set_private_dir(target.parent)
        reject_symlink_or_foreign_owner(target)
        payload = {
            "alg": "ed25519",
            "key_id": self.key_id,
            "public_key_hex": self.public_key_hex,
            "seed_hex": self._seed.hex(),
        }
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        atomic_write_bytes(target, raw, readonly=False)
        set_private_file(target)
        return target

    @classmethod
    def load_private_key(cls, path: Path | str) -> Ed25519KeyPair:
        """Load and validate an Ed25519 private key file (rejecting symlinks/foreign owners)."""
        from raildeck.kernel.os_compat import reject_symlink_or_foreign_owner

        target = Path(path)
        reject_symlink_or_foreign_owner(target)
        loaded = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict) or loaded.get("alg") != "ed25519":
            raise ValueError("Invalid Ed25519 private key format")
        seed_hex = loaded.get("seed_hex")
        if not isinstance(seed_hex, str):
            raise ValueError("Missing seed_hex in private key file")
        kp = cls.from_seed(bytes.fromhex(seed_hex))
        declared_pub = loaded.get("public_key_hex")
        if isinstance(declared_pub, str) and not hmac.compare_digest(
            declared_pub.lower(), kp.public_key_hex
        ):
            raise ValueError("Private key public_key_hex does not match derived seed")
        return kp

    def __repr__(self) -> str:
        return f"Ed25519KeyPair(key_id={self.key_id!r}, public_key_hex={self.public_key_hex!r})"


def default_operator_key_path() -> Path:
    """Return the persisted operator Ed25519 key path honoring RDK_OPERATOR_KEY_PATH / RDK_HOME."""
    env_key = os.environ.get("RDK_OPERATOR_KEY_PATH", "").strip()
    if env_key:
        return Path(env_key).expanduser()
    env_home = os.environ.get("RDK_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve() / "keys" / "operator.json"
    return Path.home() / ".raildeck" / "keys" / "operator.json"


def default_attestation_key_path() -> Path:
    """Return the local DSSE attestation key path (isolated from operator approval custody)."""
    env_att = os.environ.get("RDK_ATTESTATION_KEY_PATH", "").strip()
    if env_att:
        return Path(env_att).expanduser()
    env_key = os.environ.get("RDK_OPERATOR_KEY_PATH", "").strip()
    if env_key:
        return Path(env_key).expanduser()
    env_home = os.environ.get("RDK_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve() / "keys" / "attestation.json"
    return Path.home() / ".raildeck" / "keys" / "attestation.json"


def load_or_create_attestation_key(path: Path | None = None) -> Ed25519KeyPair:
    """Load or create the local DSSE attestation key without touching `keys/operator.json`."""
    return load_or_create_operator_key(default_attestation_key_path() if path is None else path)


def load_or_create_operator_key(path: Path | None = None) -> Ed25519KeyPair:
    """Load or lazily generate and persist the operator Ed25519 keypair with 0700/0600 perms."""
    from raildeck.kernel.os_compat import reject_symlink_or_foreign_owner, set_private_dir

    target = default_operator_key_path() if path is None else Path(path)
    set_private_dir(target.parent)
    reject_symlink_or_foreign_owner(target)
    if target.exists():
        return Ed25519KeyPair.load_private_key(target)
    kp = Ed25519KeyPair.generate()
    kp.save_private_key(target)
    return kp
