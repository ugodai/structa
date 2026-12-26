"""structa check MODEL.json [--contract strict|existential] [--compute-coarsest]

Exit code: 0 admissible, 1 inadmissible (the model or the candidate),
2 bad input, 3 budget exceeded.
"""
from __future__ import annotations

import argparse
import json
import sys

from .quotient.budget import BUDGET_EXCEEDED, Budget
from .quotient.check import ADMISSIBLE, check_model


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='structa')
    commands = parser.add_subparsers(dest='command', required=True)
    check = commands.add_parser('check', help='audit a finite quotient model', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    check.add_argument('model', help='JSON file, or - for standard input')
    check.add_argument('--contract', choices=['strict', 'existential'], default='strict')
    check.add_argument('--compute-coarsest', action='store_true', help='also compute theta* (strict only)')
    defaults = Budget()
    for name in ('max_nodes', 'max_tables', 'max_steps'):
        check.add_argument('--' + name.replace('_', '-'), type=int, default=getattr(defaults, name))
    args = parser.parse_args(argv)
    try:
        if args.model == '-': model = json.load(sys.stdin)
        else:
            with open(args.model, encoding='utf-8') as handle: model = json.load(handle)
        report = check_model(model, args.contract, args.compute_coarsest,
                             Budget(args.max_nodes, args.max_tables, args.max_steps))
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f'structa: {type(e).__name__}: {e}', file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report['status'] == BUDGET_EXCEEDED: return 3
    ok = report['status'] == ADMISSIBLE and report.get('candidate', {}).get('admissible', True)
    return 0 if ok else 1

if __name__ == '__main__':
    sys.exit(main())
