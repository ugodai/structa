import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from structa.anchoring.anchor_store import AnchorRecord, ZERO_HASH, anchor_record_hash
from structa.anchoring.checkpoints import create_anchor_checkpoint, AnchorTrustStore, sign_anchor_checkpoint, verify_signed_anchor_checkpoint, encode_signed_anchor_checkpoint, decode_signed_anchor_checkpoint

def checkpoint():
    rh=anchor_record_hash('graph-A',1,'11'*32,'22'*32,ZERO_HASH,None)
    return create_anchor_checkpoint(AnchorRecord('graph-A',1,'11'*32,'22'*32,ZERO_HASH,rh,None))

def pub(k): return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def test_ed25519_sign_and_trusted_verify():
    key=Ed25519PrivateKey.generate(); signed=sign_anchor_checkpoint(checkpoint(),key)
    trust=AnchorTrustStore.from_public_keys([pub(key)])
    assert verify_signed_anchor_checkpoint(signed,trust)

def test_untrusted_and_revoked_keys_are_rejected():
    key=Ed25519PrivateKey.generate(); signed=sign_anchor_checkpoint(checkpoint(),key)
    assert not verify_signed_anchor_checkpoint(signed,AnchorTrustStore.from_public_keys([pub(Ed25519PrivateKey.generate())]))
    trust=AnchorTrustStore.from_public_keys([pub(key)],[signed.key_id])
    assert not verify_signed_anchor_checkpoint(signed,trust)

def test_tampered_checkpoint_or_signature_is_rejected():
    from dataclasses import replace
    key=Ed25519PrivateKey.generate(); signed=sign_anchor_checkpoint(checkpoint(),key)
    trust=AnchorTrustStore.from_public_keys([pub(key)])
    assert not verify_signed_anchor_checkpoint(replace(signed,signature=b'\0'*64),trust)
    badcp=replace(signed.checkpoint,graph_root='33'*32)
    assert not verify_signed_anchor_checkpoint(replace(signed,checkpoint=badcp),trust)

def test_signed_checkpoint_binary_roundtrip_and_strictness():
    key=Ed25519PrivateKey.generate(); signed=sign_anchor_checkpoint(checkpoint(),key)
    encoded=encode_signed_anchor_checkpoint(signed)
    assert decode_signed_anchor_checkpoint(encoded)==signed
    with pytest.raises(ValueError): decode_signed_anchor_checkpoint(encoded+b'!')
