# Artifact review checklist

1. Verify approved task ID, digest, base commit and scope.
2. Check actual paths, file hashes, sizes and implementation report. Do not open unreviewed generated code with active execution or unrestricted network access.
3. Review source for security risks, unexpected dependencies, unsupported claims and design issues.
4. Record independent test evidence for every acceptance criterion: PASS, PARTIAL, FAIL or NOT_TESTED. Notes must explain the evidence or gap.
5. Use CHANGES_REQUESTED for unresolved requirements. LAB_ACCEPTED requires all criteria PASS, and means lab review only, never permission to merge or deploy.
6. Preview the review digest and decision JSON locally before explicit approval. The digest binds the artifact snapshot, not the proposed decision JSON; the operator must review that file immediately before recording.
7. Retain original failed attempts, review records and evidence; never modify history to force success.
