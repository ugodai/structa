import pytest
from structa import *
from test_link import links

def channels(links):
    alice, bob, _ = links
    return alice.channel, bob.channel

def test_epochs_advance_automatically_and_manually(links):
    a, b = channels(links); a.rekey_after_messages = 3
    keys = set()
    for i in range(10):
        assert b.decrypt(a.encrypt(bytes([i]))) == bytes([i])
        keys.add(b._recv_key)
    assert (a.send_epoch, b.recv_epoch, len(keys)) == (3, 3, 4)
    a.rekey(); assert b.decrypt(a.encrypt(b'x')) == b'x' and b.recv_epoch == 4
    assert b.send_epoch == 0 and a.decrypt(b.encrypt(b'y')) == b'y'     # directions are independent

def test_byte_threshold(links):
    a, b = channels(links); a.rekey_after_bytes = 10
    for _ in range(3): assert b.decrypt(a.encrypt(bytes(8))) == bytes(8)
    assert b.recv_epoch == 2

def test_old_and_skipped_epochs_are_refused(links):
    a, b = channels(links)
    old = a.encrypt(b'0'); b.decrypt(old); a.rekey(); b.decrypt(a.encrypt(b'1'))
    with pytest.raises(SPCPError): b.decrypt(old)
    a.rekey(); a.encrypt(b'lost'); a.rekey()
    with pytest.raises(SPCPAuthenticationError): b.decrypt(a.encrypt(b'2'))

def test_forged_first_frame_does_not_move_the_epoch(links):
    a, b = channels(links); b.decrypt(a.encrypt(b'0')); a.rekey()
    good = a.encrypt(b'1')
    with pytest.raises(SPCPAuthenticationError): b.decrypt(good[:-1] + bytes((good[-1] ^ 1,)))
    assert b.recv_epoch == 0 and b.decrypt(good) == b'1' and b.recv_epoch == 1
