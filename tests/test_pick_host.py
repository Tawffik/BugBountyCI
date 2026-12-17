"""The chooser picks a programme; the hunter scans a host. This is the rule that joins them.

Run 50055378509 died in seventeen seconds on 2026-12-17 with `Target is not a valid domain name: 'ifood'`,
because scheduled-hunt.yml handed the programme id to the hunter as `target`. The hunter was right and the
chooser was wrong. These cases pin the rule that replaces "the first row in the file", and pin the wiring
so the slug cannot quietly become the target again.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import pick_host  # noqa: E402

IFOOD = ['www.ifood.com.br', 'marketplace.ifood.com.br', 'gestordepedidos.ifood.com.br',
         'wsloja.ifood.com.br', 'static-images.ifood.com.br', 'developer.ifood.com.br',
         'api.fstr.rocks', 'rc.fstr.rocks', '*.movilepay.com', '*.movilepay.com.br',
         '*.zoop.com.br', '*.zoop.ws', '*.dash.zoop.com.br', 'minhaconta.zoop.com.br',
         'contadigital.ifoodpago.com.br', 'portal.ifoodpago.com.br']


def test_no_apex_falls_to_www():
    host, rule = pick_host.pick(IFOOD)
    assert host == 'www.ifood.com.br', (host, rule)
    assert rule.startswith('www'), rule


def test_an_apex_in_the_list_wins():
    host, rule = pick_host.pick(['www.example.com', 'api.example.com', 'example.com'])
    assert host == 'example.com', (host, rule)
    assert rule.startswith('apex'), rule


def test_the_rule_does_not_depend_on_the_order_of_the_file():
    # The reason for a rule rather than "the first row": the authority is rebuilt, and row order moves.
    assert pick_host.pick(IFOOD)[0] == pick_host.pick(list(reversed(IFOOD)))[0]
    assert pick_host.pick(['b.example.com', 'a.example.com'])[0] == \
        pick_host.pick(['a.example.com', 'b.example.com'])[0]


def test_a_wildcard_is_never_the_target():
    host, _ = pick_host.pick(['*.example.com', '*.other.example'])
    assert host is None


def test_no_www_and_no_apex_takes_fewest_labels_then_alphabetical():
    host, rule = pick_host.pick(['deep.api.example.com', 'api.example.com', 'zeta.example.com'])
    assert host == 'api.example.com', (host, rule)
    assert rule.startswith('fewest labels'), rule


def test_the_entry_shapes_the_authority_actually_writes():
    entry = {'id': 'ifood', 'in_scope': [{'pattern': 'www.ifood.com.br', 'note': 'named in scope'},
                                         {'pattern': '*.zoop.com.br', 'note': 'named in scope'}],
             'excluded': [{'pattern': 'shop.ifood.com.br'}]}
    assert pick_host.patterns(entry) == ['www.ifood.com.br', '*.zoop.com.br']
    assert pick_host.pick(pick_host.patterns(entry))[0] == 'www.ifood.com.br'


def test_the_dispatch_hands_the_hunter_a_host_and_not_a_programme_id():
    workflow = (ROOT / '.github/workflows/scheduled-hunt.yml').read_text(encoding='utf-8')
    assert '-f target="${{ steps.scope.outputs.host }}"' in workflow
    assert '-f target="${{ steps.pick.outputs.slug }}"' not in workflow, \
        'the programme id is not a scan target: this is the 50055378509 defect'
    assert 'scripts/pick_host.py' in workflow


def test_the_chooser_job_checks_out_the_repository_it_calls_into():
    # 2026-12-17, chooser run 50056702158: the job checked out bounty-targets into estate/ and nothing else,
    # so `python3 scripts/pick_host.py` ran against an empty directory - `No such file or directory`, exit 2,
    # and the dispatch it guards never happened. A step that calls a file is only a step if the file is there.
    import yaml
    doc = yaml.safe_load((ROOT / '.github/workflows/scheduled-hunt.yml').read_text(encoding='utf-8'))
    steps = doc['jobs']['pick-and-dispatch']['steps']
    checkouts = [s for s in steps if 'checkout' in str(s.get('uses', ''))]
    assert checkouts, 'the job checks nothing out at all'
    assert any('repository' not in (s.get('with') or {}) for s in checkouts), \
        'no self-checkout: every scripts/... path in this job resolves against an empty directory'
