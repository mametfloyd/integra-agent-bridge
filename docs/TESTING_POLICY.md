# Testing policy

Run regression tests before each baseline commit. Mock tests verify bridge behavior but not live vendor integration. Historical event replay verifies observed event compatibility. Live tests must be explicitly approved and scoped to disposable lab tasks. Avoid consuming AI quota to repeat already-established tests.

Independent review should record actual artifact hashes and measured results. For static websites check source, local dependencies, responsive layouts, keyboard navigation and visual quality. Clearly mark untested criteria. No acceptance solely from agent exit code or self-report.

Before production use, require negative filesystem and network isolation tests, credential protection, bounded process handling and cancellation, authenticated approvals, audit integrity and an explicitly authorized staging pilot. These policies are documentation, not automatic enforcement.
