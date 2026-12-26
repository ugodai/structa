import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from structa import *

def pub(k): return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

class Clock:
    now = 100.0
    def __call__(self): return self.now

class Counting(Responder):
    calls = 0
    def respond(self, hello):
        self.calls += 1
        return super().respond(hello)

@pytest.fixture
def env(tmp_path):
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    stores = SPCPReplayStore(tmp_path / 'a.db'), SPCPReplayStore(tmp_path / 'b.db')
    clock = Clock()
    responder = Counting('bob', b, {'alice': pub(a)}, stores[1])
    def connect(guard, source='10.0.0.1'):
        ta, tb = InMemoryTransport.pair()
        i = LinkInitiator(ta, Initiator('alice', 'bob', a, pub(b), stores[0]))
        return i, LinkResponder(tb, responder, guard=guard, source=source), ta, tb
    yield connect, responder, clock
    for s in stores: s.close()

def test_cookie_round_trip_before_any_public_key_work(env):
    connect, responder, clock = env
    i, r, _, _ = connect(HandshakeGuard(clock=clock))
    i.start()
    assert r.accept() is False and responder.calls == 0 and r.guard.pending_count == 0
    assert i.finish() is None                       # returns the cookie
    assert r.accept() is True and responder.calls == 1
    alice = i.finish(); bob = r.finish()
    alice.send(MessageKind.ACK, b'ok')
    assert bob.receive() == (MessageKind.ACK, b'ok') and r.guard.pending_count == 0

def test_cookie_is_bound_to_source_hello_and_time():
    clock = Clock(); guard = HandshakeGuard(clock=clock)
    with pytest.raises(CookieRequired) as first: guard.admit('a', b'hello')
    cookie = first.value.cookie
    for source, hello, c in (('b', b'hello', cookie), ('a', b'other', cookie),
                             ('a', b'hello', cookie[:-1] + bytes((cookie[-1] ^ 1,)))):
        with pytest.raises(CookieRequired): guard.admit(source, hello, c)
    assert guard.pending_count == 0
    clock.now += 31
    with pytest.raises(CookieRequired): guard.admit('a', b'hello', cookie)

def test_rate_limits_and_pending_bound():
    clock = Clock()
    guard = HandshakeGuard(require_cookie=False, source_burst=2, source_rate=1, max_pending=3,
                           pending_lifetime=5, max_hello_bytes=10, clock=clock)
    with pytest.raises(HandshakeRefused, match='too large'): guard.admit('a', bytes(11))
    guard.admit('a', b'h'); guard.admit('a', b'h')
    with pytest.raises(HandshakeRefused, match='source'): guard.admit('a', b'h')
    guard.admit('b', b'h')
    with pytest.raises(HandshakeRefused, match='unfinished'): guard.admit('c', b'h')
    clock.now += 6
    assert guard.pending_count == 0
    guard.admit('a', b'h')                          # tokens refilled

def test_overall_limit_and_bounded_source_table():
    guard = HandshakeGuard(require_cookie=False, total_burst=3, total_rate=0, max_sources=2, clock=Clock())
    for source in 'abc': guard.release(guard.admit(source, b'h'))
    assert len(guard._sources) == 2
    with pytest.raises(HandshakeRefused, match='overall'): guard.admit('d', b'h')

def test_expired_handshake_cannot_be_completed(env):
    connect, _, clock = env
    i, r, _, _ = connect(HandshakeGuard(require_cookie=False, pending_lifetime=5, clock=clock))
    i.start(); r.accept(); i.finish(); clock.now += 6
    with pytest.raises(SPCPError, match='expired'): r.finish()

def test_failed_hello_releases_its_slot(env):
    connect, _, clock = env
    guard = HandshakeGuard(require_cookie=False, clock=clock)
    _, r, ta, _ = connect(guard)
    ta.send(encode_frame(Frame(MessageKind.HELLO, b'junk')))
    with pytest.raises(SPCPError): r.accept()
    assert guard.pending_count == 0

def test_guard_needs_a_source(env):
    with pytest.raises(ValueError): env[0](HandshakeGuard(), source=None)
