#!/usr/bin/env bash
# Independent hybrid-signature composition cross-check using OpenSSL's
# separate Ed25519 and ML-DSA-65 implementations (OpenSSL 4.1.0 verified).
# It reconstructs the exact Peergent v3 domain-prefixed messages from the
# pinned vectors and verifies each published signature half independently.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VECTORS="$ROOT/crates/peergent-crypto/tests/vectors/peergent_v3.rs"

OPENSSL_VERSION="$(openssl version)"
echo "OpenSSL: $OPENSSL_VERSION"

python3 - "$VECTORS" <<'PY'
import base64, os, re, subprocess, sys, tempfile

vectors_path = sys.argv[1]
text = open(vectors_path).read()
consts = dict(re.findall(r'pub const (\w+): &str =\s*"([^"]*)";', text))

def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def spki(alg_id, key):
    bitstr = b"\x03" + der_len(len(key) + 1) + b"\x00" + key
    body = alg_id + bitstr
    return b"\x30" + der_len(len(body)) + body

ED25519_ALG = bytes.fromhex("300506032b6570")
MLDSA65_ALG = bytes.fromhex("300b0609608648016503040312")

def verify_openssl(name, alg, pubkey, msg, sig, tmp):
    stem = name.replace("/", "_")
    pub_path = os.path.join(tmp, stem + ".pub.der")
    msg_path = os.path.join(tmp, stem + ".msg")
    sig_path = os.path.join(tmp, stem + ".sig")
    open(pub_path, "wb").write(spki(alg, pubkey))
    open(msg_path, "wb").write(msg)
    open(sig_path, "wb").write(sig)
    proc = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_path,
         "-keyform", "DER", "-rawin", "-in", msg_path, "-sigfile", sig_path],
        capture_output=True, text=True,
    )
    if proc.returncode != 0 or "Signature Verified Successfully" not in (proc.stdout + proc.stderr):
        raise SystemExit(f"FAILED {name}: {proc.stdout} {proc.stderr}")
    print(f"OK {name}")

ed_pub = b64url(consts["IDENTITY_ED25519_PUB"])
ml_pub = b64url(consts["IDENTITY_ML_DSA_PUB"])
assert len(ed_pub) == 32, len(ed_pub)
assert len(ml_pub) == 1952, len(ml_pub)
test_message = b"peergent/test-vector/v3"

with tempfile.TemporaryDirectory() as tmp:
    for purpose, key in [
        ("invite", "INVITE"),
        ("pair-open", "PAIR_OPEN"),
        ("pair-confirm", "PAIR_CONFIRM"),
        ("envelope", "ENVELOPE"),
        ("channel-auth", "CHANNEL_AUTH"),
    ]:
        for alg_name, alg_id, pub, prefix, sig_key in [
            ("ed25519", ED25519_ALG, ed_pub, b"peergent/sig/v3/" + purpose.encode() + b"/ed25519\x00", f"SIG_{key}_ED25519"),
            ("ml-dsa-65", MLDSA65_ALG, ml_pub, b"peergent/sig/v3/" + purpose.encode() + b"/ml-dsa-65\x00", f"SIG_{key}_ML_DSA"),
        ]:
            msg = prefix + test_message
            sig = b64url(consts[sig_key])
            assert len(sig) == (64 if alg_name == "ed25519" else 3309)
            verify_openssl(f"{purpose}/{alg_name}", alg_id, pub, msg, sig, tmp)

    # Channel-auth responder transcript: domain prefix + transcript bytes.
    transcript = bytes.fromhex(consts["CHANNEL_AUTH_TRANSCRIPT_HEX"])
    assert transcript == b"peergent/channel-auth/v3/responder\x00" + b"\x42" * 32
    for alg_name, alg_id, pub, prefix, sig_key in [
        ("ed25519", ED25519_ALG, ed_pub, b"peergent/sig/v3/channel-auth/ed25519\x00", "CHANNEL_AUTH_SIG_ED25519"),
        ("ml-dsa-65", MLDSA65_ALG, ml_pub, b"peergent/sig/v3/channel-auth/ml-dsa-65\x00", "CHANNEL_AUTH_SIG_ML_DSA"),
    ]:
        verify_openssl(
            f"channel-auth-transcript/{alg_name}",
            alg_id, pub, prefix + transcript, b64url(consts[sig_key]), tmp,
        )

print("ALL OPENSSL CROSS-CHECKS PASSED (12 Ed25519/ML-DSA-65 signatures over 6 domain-separated transcripts)")
PY
