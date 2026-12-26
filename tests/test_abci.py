import json, os, runpy, subprocess, sys
from pathlib import Path
import pytest
from structa.abci import Code, StructaApp, build_tx, decode_tx

ROOT = Path(__file__).parents[1]
NET = runpy.run_path(str(ROOT / 'examples' / 'cometbft_testnet.py'))
CHAIN, G = 'test-chain', 'example-graph'

@pytest.fixture(scope='module')
def signed(tmp_path_factory):
    producer = NET['Producer'](tmp_path_factory.mktemp('producer'))
    first = producer.transaction(CHAIN, G, 1, 0)
    second = producer.transaction(CHAIN, G, 2, 1)
    return json.dumps(producer.genesis_state()).encode(), first, second, producer

def app_at(path, state):
    app = StructaApp(path); app.init_chain(CHAIN, state)
    return app

def test_accepts_in_order_and_refuses_replay(signed, tmp_path):
    state, first, second, _ = signed
    app = app_at(tmp_path / 'a.db', state)
    assert app.check_tx(second) is Code.WRONG_EPOCH
    codes, root = app.finalize_block(1, [first, first, second])
    assert codes == [Code.OK, Code.WRONG_EPOCH, Code.OK]
    app.commit()
    assert app.app_hash() == root and app.graphs[G]['epoch'] == 2
    replay = build_tx(NET['POLICY_ID'], G, 3, decode_tx(first)[3])
    assert app.check_tx(replay) is Code.INVALID_EVIDENCE

@pytest.mark.parametrize('tx,code', [
    (b'junk', Code.MALFORMED),
    (build_tx('nobody', G, 1, b''), Code.UNKNOWN_POLICY),
    (build_tx('example.atom-type/1', G, 1, b'x'), Code.INVALID_EVIDENCE)])
def test_bad_transactions(signed, tmp_path, tx, code):
    assert app_at(tmp_path / 'a.db', signed[0]).check_tx(tx) is code

def test_budget_has_its_own_code(signed, tmp_path):
    state = json.loads(signed[0]); state['policies'][NET['POLICY_ID']]['max_steps'] = 1
    app = app_at(tmp_path / 'a.db', json.dumps(state).encode())
    assert app.check_tx(signed[1]) is Code.BUDGET_EXCEEDED

def test_only_committed_blocks_survive_restart(signed, tmp_path):
    state, first, second, _ = signed
    app = app_at(tmp_path / 'a.db', state)
    app.finalize_block(1, [first]); app.commit()
    root = app.app_hash()
    app.finalize_block(2, [second]); app.close()          # crash before commit
    again = StructaApp(tmp_path / 'a.db')
    assert (again.height, again.app_hash(), again.graphs[G]['epoch']) == (1, root, 1)
    assert again.finalize_block(2, [second])[0] == [Code.OK]

def test_replicas_in_separate_processes_agree(signed, tmp_path):
    """Different hash seeds would expose any dependence on set ordering."""
    state, first, second, _ = signed
    (tmp_path / 'in.json').write_text(json.dumps([state.decode(), first.hex(), second.hex()]))
    script = ('import json,sys\nfrom structa.abci import StructaApp\n'
              's,a,b=json.load(open(sys.argv[1]))\napp=StructaApp(sys.argv[2])\n'
              f'app.init_chain({CHAIN!r}, s.encode())\n'
              'codes,root=app.finalize_block(1,[bytes.fromhex(a), b"junk", bytes.fromhex(b)])\n'
              'print([int(c) for c in codes], root.hex())')
    seen = {subprocess.run([sys.executable, '-c', script, str(tmp_path / 'in.json'), str(tmp_path / f'{seed}.db')],
                           env=dict(os.environ, PYTHONHASHSEED=seed), check=True, capture_output=True,
                           text=True).stdout for seed in ('1', '2', '3')}
    assert len(seen) == 1 and seen.pop().startswith('[0, 1, 0] ')

def test_genesis_must_name_a_reachable_threshold(signed, tmp_path):
    state = json.loads(signed[0]); state['minimum_witnesses'] = 3
    with pytest.raises(ValueError): app_at(tmp_path / 'a.db', json.dumps(state).encode())

def test_query_tells_a_client_what_to_sign(signed, tmp_path):
    app = app_at(tmp_path / 'a.db', signed[0])
    answer = json.loads(app.query(f'/graph/{G}'))
    assert answer['record'] is None and answer['next_epoch'] == 1 and len(answer['next_nonce']) == 64
    assert app.query('/other') is None
