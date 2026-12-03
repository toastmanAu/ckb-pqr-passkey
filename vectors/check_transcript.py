#!/usr/bin/env python3
"""Independent recomputation of vectors/v0.8.1/transcript.json.

Pure Python standard library; shares no code with the Rust implementation. Checks
identity derivation, the ML-DSA key commitment, the authorization roots (including the
WitnessArgs lock blanking), the creation root, the enrollment digest and the recovery
commitment. Signatures are not checked here (see tests/vm/tests/crosslib.rs).

    python3 -I vectors/check_transcript.py
"""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
V = json.load(open(os.path.join(HERE, "v0.8.1", "transcript.json")))
b = bytes.fromhex
failures = []


def check(name, got, want):
    ok = got == want
    print(("ok   " if ok else "FAIL ") + name)
    if not ok:
        failures.append(name)


def h256(*parts):
    h = hashlib.blake2b(digest_size=32, person=b"ckb-default-hash")
    for p in parts:
        h.update(p)
    return h.digest()


def h512(*parts):
    h = hashlib.sha512()
    for p in parts:
        h.update(p)
    return h.digest()


def u16(n): return struct.pack("<H", n)
def u32(n): return struct.pack("<I", n)
def u64(n): return struct.pack("<Q", n)


def field(tag, data):
    return u16(tag) + u64(len(data)) + data


def table(fields):
    """Molecule table: total size, one offset per field, then the fields."""
    header = 4 + 4 * len(fields)
    offsets, at = [], header
    for f in fields:
        offsets.append(at)
        at += len(f)
    return u32(at) + b"".join(u32(o) for o in offsets) + b"".join(fields)


def script(code_hash, hash_type, args):
    return table([code_hash, bytes([hash_type]), u32(len(args)) + args])


def parse_table(data, count):
    total = struct.unpack_from("<I", data, 0)[0]
    assert total == len(data), "table size"
    offs = [struct.unpack_from("<I", data, 4 + 4 * i)[0] for i in range(count)] + [total]
    assert offs[0] == 4 + 4 * count, "table header"
    return [data[offs[i]:offs[i + 1]] for i in range(count)]


def blank_lock(witness):
    """WitnessArgs with lock replaced by Some(empty Bytes); other fields byte for byte."""
    lock, input_type, output_type = parse_table(witness, 3)
    assert len(lock) >= 4, "lock must be present"
    return table([u32(0), input_type, output_type])


def collection(items):
    out = u32(len(items))
    for index, data in items:
        out += u64(index) + u64(len(data)) + data
    return out


DATA2 = 4
network = b(V["network"])
kernel = b(V["kernel_data_hash"])

# identity ------------------------------------------------------------------------
creation_id = h256(b(V["first_input"]), u64(V["state_output_index"]))
type_script = script(kernel, DATA2, b"\x02\x01" + creation_id)
account_id = h256(type_script)
lock_script = script(kernel, DATA2, b"\x01" + account_id)
check("type script", type_script.hex(), V["identity"]["type_script"])
check("account id", account_id.hex(), V["identity"]["account_id"])
check("lock script", lock_script.hex(), V["identity"]["lock_script"])

# state bytes carry what the identity and keys say --------------------------------
state = b(V["state_sequence_5"])
check("state magic and sequence", (state[:4], struct.unpack_from("<Q", state, 8)[0]), (b"CKAS", 5))
check("SLH public key is stored in full", b(V["keys"]["slh_sha2_192s_public_key"]) in state, True)
check("ML-DSA commitment is stored", b(V["keys"]["mldsa65_key_commitment"]) in state, True)


def auth_root(domain, operation, sequence, state_bytes, raw, group, extra, successor):
    t = field(1, domain) + field(2, b"\x02") + field(3, network) + field(4, account_id)
    t += field(5, lock_script) + field(6, bytes([operation])) + field(7, type_script)
    t += field(8, u64(sequence)) + field(9, state_bytes) + field(10, raw)
    t += field(11, group) + field(12, extra)
    t += field(13, b"" if successor is None else u64(successor))
    return h512(t)


raw = b(V["raw_tx"])

# SPEND -----------------------------------------------------------------------------
s = V["spend"]
w = [b(x) for x in s["witnesses"]]
group = [(i, blank_lock(w[i]) if n == 0 else w[i]) for n, i in enumerate(s["group"])]
extra = [(i, w[i]) for i in range(s["input_count"], len(w))]
root = auth_root(b"CKB_ACCOUNT_AUTHORIZATION_V2", 1, 5, state, raw, collection(group), collection(extra), None)
check("spend authorization root", root.hex(), s["authorization_root"])

# ROTATE ----------------------------------------------------------------------------
r = V["rotate"]
w = [b(x) for x in r["witnesses"]]
group = [(i, blank_lock(w[i]) if n == 0 else w[i]) for n, i in enumerate(r["group"])]
extra = [(i, w[i]) for i in range(r["input_count"], len(w))]
rotate_root = auth_root(b"CKB_ACCOUNT_AUTHORIZATION_V2", 2, 5, state, raw, collection(group), collection(extra), r["successor_index"])
check("rotate authorization root", rotate_root.hex(), r["authorization_root"])
check("spend and rotate roots differ", root != rotate_root, True)

successor = b(V["successor_state_sequence_6"])
enroll = h512(
    field(1, b"CKB_ACCOUNT_ENROLLMENT_V2") + field(2, network) + field(3, account_id) + field(4, rotate_root)
    + field(5, u64(6)) + field(6, successor) + field(7, u16(r["enrollment_slot"]))
)
check("enrollment digest", enroll.hex(), r["enrollment_digest"])

# CREATE ----------------------------------------------------------------------------
create_root = auth_root(b"CKB_ACCOUNT_CREATION_V2", 8, 0, b"", raw, u32(0), u32(0), V["state_output_index"])
check("creation root", create_root.hex(), V["create"]["creation_root"])

# commitments -----------------------------------------------------------------------
check(
    "recovery commitment",
    h512(b"CKB_ACCOUNT_RECOVERY_PROPOSAL_V2", successor).hex(),
    V["recovery_commitment_of_successor"],
)

print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
