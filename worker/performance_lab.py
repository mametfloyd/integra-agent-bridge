"""Bounded synthetic audit store benchmark; no process dispatch."""
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import sqlite3
import statistics
import tempfile
import time
import uuid
from audit_lab import AuditLabStore

SIZES = (8, 64, 256)
EVIDENCE = hashlib.sha256(b'synthetic benchmark; no process launched').hexdigest()


def timed(fn):
    start = time.perf_counter_ns()
    result = fn()
    return (time.perf_counter_ns()-start)/1_000_000, result


def summarize(values):
    if not values or any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError('INVALID_SAMPLE')
    ordered = sorted(values)
    return {'medianMs': round(statistics.median(ordered), 3),
            'p95Ms': round(ordered[math.ceil(.95*len(ordered))-1], 3),
            'maxMs': round(ordered[-1], 3)}


def run_case(parent, size):
    if type(size) is not int or not 1 <= size <= max(SIZES):
        raise ValueError('BENCHMARK_SIZE_DENIED')
    with tempfile.TemporaryDirectory(prefix='integra-perf-', dir=parent) as folder:
        db = Path(folder)/'audit.sqlite'
        store = AuditLabStore.initialize(db)
        jobs, ids, status_times, verify_times = [], [], [], []
        terminal = {'state':'SUCCEEDED','revision':3,'evidenceDigest':EVIDENCE}
        start = time.perf_counter()
        for _ in range(size):
            req, job = str(uuid.uuid4()), str(uuid.uuid4())
            ids.append(job)
            t, result = timed(lambda: store.admit(req, job))
            if not result['created'] or result['snapshot']['revision'] != 1:
                raise RuntimeError('ADMISSION_MISMATCH')
            t2, result = timed(lambda: store.transition(job, 1, 'RUNNING'))
            if result != {'state':'RUNNING','revision':2,'evidenceDigest':None}:
                raise RuntimeError('RUNNING_MISMATCH')
            t3, result = timed(lambda: store.transition(job, 2, 'SUCCEEDED', EVIDENCE))
            if result != terminal:
                raise RuntimeError('TERMINAL_MISMATCH')
            jobs.append(t+t2+t3)
        write_wall = time.perf_counter()-start
        checkpoint = store.verify()
        if checkpoint['count'] != 3*size:
            raise RuntimeError('EVENT_COUNT_MISMATCH')
        for i in range(32):
            t, result = timed(lambda: store.status(ids[i % size]))
            if result != terminal:
                raise RuntimeError('STATUS_MISMATCH')
            status_times.append(t)
        for _ in range(5):
            t, result = timed(lambda: store.verify(checkpoint))
            if result != checkpoint:
                raise RuntimeError('CHECKPOINT_MISMATCH')
            verify_times.append(t)
        return {'jobs':size,'events':checkpoint['count'],'dbBytes':db.stat().st_size,
                'writeWallSeconds':round(write_wall,3),'job':summarize(jobs),
                'status':summarize(status_times),'verify':summarize(verify_times),
                'firstQuarterJob':summarize(jobs[:max(1,size//4)]),
                'lastQuarterJob':summarize(jobs[-max(1,size//4):])}


def benchmark(parent):
    if os.geteuid() == 0:
        raise RuntimeError('NON_ROOT_REQUIRED')
    start = time.perf_counter()
    usage = resource.getrusage(resource.RUSAGE_SELF)
    cases = [run_case(parent,size) for size in SIZES]
    end = resource.getrusage(resource.RUSAGE_SELF)
    return {'schemaVersion':1,'syntheticOnly':True,'uid':os.geteuid(),
            'pythonVersion':platform.python_version(),'sqliteVersion':sqlite3.sqlite_version,
            'wallSeconds':round(time.perf_counter()-start,3),
            'cpuSeconds':round(end.ru_utime+end.ru_stime-usage.ru_utime-usage.ru_stime,3),
            'peakRssKiB':end.ru_maxrss,'cases':cases}
