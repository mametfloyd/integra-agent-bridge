"""Offline controls for the fixed package, with no Docker access required."""
from pathlib import Path
import hashlib
import json
import runpy

lab = runpy.run_path(str(Path(__file__).with_name('offline-lab.py')))
raw = Path(__file__).with_name('review-pair.json').read_bytes()
pin = lab['PAIR_PIN']
pair = lab['approved_pair']()
if tuple(pair) != ('index.html', 'styles.css'):
    raise RuntimeError('WRONG_PAIR')


def reject(data, digest, expected):
    try:
        lab['decode_pair'](data, digest)
    except RuntimeError as exc:
        if str(exc) == expected:
            return
        raise
    raise RuntimeError('INVALID_PAIR_ACCEPTED')


reject(raw + b' ', pin, 'UNAPPROVED_PACKAGE')
for case in ('hash', 'length', 'extra', 'dispatch'):
    candidate = json.loads(raw)
    css = candidate['files']['styles.css']
    if case == 'hash':
        css['text'] = 'x' + css['text'][1:]
    elif case == 'length':
        css['bytes'] += 1
    elif case == 'extra':
        candidate['files']['extra'] = css
    else:
        candidate['dispatchAuthorized'] = True
    altered = json.dumps(candidate).encode()
    reject(altered, hashlib.sha256(altered).hexdigest(),
           'PACKAGE_FILE' if case in ('hash', 'length') else 'PACKAGE_SCOPE')
print('PAIR_CONTROLS_PASS 1 accepted 5 rejected')
