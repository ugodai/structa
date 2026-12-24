import runpy
from pathlib import Path

def test_end_to_end_example(tmp_path):
    example = runpy.run_path(str(Path(__file__).parents[1] / 'examples' / 'end_to_end.py'))
    result = example['run'](tmp_path)
    assert result['restored'] and result['receipts'] == 2
