# Phase 4C.2a — Offline synthetic lifecycle (0.4.8)

`worker/job_store.py` is a local library only. It does not import or modify the installed SSH dispatcher, protocol endpoint, gate, legacy runner, firewall, SSH configuration or credentials. There is no CLI or remote access to this store. No AI invocation, actual job execution, or service installation is permitted by this phase.

The database is explicitly initialized in a trusted private directory; reopening a missing database fails instead of creating one. Exclusive creation prevents accidental overwrite. SQLite standard-library driver (SQLite >=3.37 for STRICT tables), foreign keys, FULL synchronous mode, bounded 2-second lock wait, BEGIN IMMEDIATE and rollback transactions are used. The two tables record a synthetic job and its unique admission request together. Same start request ID and job ID return the **current** snapshot without creating another job; a reused request ID for another job or another start request for the same job is rejected. The start digest covers the canonical wire frame including LF; it is not authentication. Status is a read, not a persisted request. Global request replay protection is not implemented. Failed admissions are not recorded.

Allowed synthetic transitions: ACCEPTED revision 1 -> RUNNING revision 2 -> SUCCEEDED or FAILED revision 3. CAS requires the expected revision; terminal states cannot be updated through the library. Only terminal snapshots require a lowercase SHA256 digest of synthetic evidence; a supplied digest is not proof of actual execution or verified evidence. Cancellation and timeout are deliberately unsupported until their execution semantics exist. A reopened RUNNING state is left unchanged, not resumed or marked failed automatically. This phase proves persistence and duplicate *admission* prevention, not exactly-once execution or crash recovery.

Use only a fresh temporary directory for tests. Run on Linux/Debian with Python 3 and SQLite >=3.37:

```sh
python3 -I -B -m unittest discover -s worker -p test_job_store.py -v
node worker/test-protocol.cjs
npm test
```

The Python suite uses disposable databases and local threads, including an injected SQL failure, lock contention, invalid transitions and reopening. No installation under `/opt`, no persistent worker DB, no external network. The existing Windows Node suite is unchanged. Before wiring SSH, define a service identity and protected data directory, schema migration/validation and tamper handling, admission authorization, quotas/rate limits, durable audit, real evidence binding, cancellation, process cleanup and recovery. Database path trust, filesystem ownership, parent symlinks, local IPC, power-loss durability and process-level crash recovery are not established by this module. Production remains BLOCKED.
