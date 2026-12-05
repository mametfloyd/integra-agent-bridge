"""Verify fixed process-tree fixture evidence against an anchored audit snapshot."""
import hashlib
import json
from integration_lab import audited_reconcile
from job_store import StoreError, require_uuid

FIELDS = ('syntheticOnly', 'jobId', 'profile', 'state', 'reason', 'leaderExit',
          'descendantExits', 'allChildrenReaped', 'childSpawned')
PROFILES = {
    'success': ('SUCCEEDED', 'NO_DESCENDANTS', 0, [], True),
    'orphan': ('FAILED', 'DESCENDANT_AFTER_LEADER_EXIT', 0, [-9], True),
    'pre-cancel': ('CANCELLED', 'PRE_SPAWN_CANCEL', None, [], False),
    'cancel': ('CANCELLED', 'SYNTHETIC_CANCEL', -15, [-9], True),
    'timeout': ('TIMED_OUT', 'DEADLINE_REACHED', -15, [-9], True),
}


def verify_evidence(path, job, checkpoint, evidence):
    require_uuid(job)
    if checkpoint is None:
        raise StoreError('EVIDENCE_CHECKPOINT_REQUIRED')
    if (type(evidence) is not dict or tuple(evidence) != FIELDS or
            evidence['syntheticOnly'] is not True or evidence['jobId'] != job or
            evidence['allChildrenReaped'] is not True or
            type(evidence['profile']) is not str or evidence['profile'] not in PROFILES or
            type(evidence['descendantExits']) is not list or
            any(type(x) is not int for x in evidence['descendantExits']) or
            type(evidence['childSpawned']) is not bool or
            (evidence['leaderExit'] is not None and type(evidence['leaderExit']) is not int)):
        raise StoreError('EVIDENCE_INVALID')
    actual = tuple(evidence[k] for k in ('state','reason','leaderExit','descendantExits','childSpawned'))
    expected = PROFILES[evidence['profile']]
    # A SIGKILL escalation may reach the leader before SIGTERM is delivered.
    if actual != expected and not (evidence['profile'] in ('cancel','timeout') and
                                   actual == (expected[0], expected[1], -9, expected[3], True)):
        raise StoreError('EVIDENCE_INVALID')
    result = audited_reconcile(path, job, checkpoint)
    snapshot = result['recovery']['snapshot']
    digest = hashlib.sha256((json.dumps(evidence, separators=(',', ':'))+'\n').encode('ascii')).hexdigest()
    if (snapshot is None or snapshot['revision'] != 3 or snapshot['state'] != evidence['state'] or
            snapshot['evidenceDigest'] != digest):
        raise StoreError('EVIDENCE_MISMATCH')
    # Digest binding only: not independent proof of actual OS process events.
    return {'audit': result['audit'], 'snapshot': snapshot, 'evidenceDigestVerified': True}
