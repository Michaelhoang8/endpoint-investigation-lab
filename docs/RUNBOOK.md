# Triage and handoff

## Start with evidence, not the alert title

1. Confirm the selected corpus, rule version and clock basis. These are recorded research exercises, not a live incident queue.
2. Inspect every contributing event and its source-line reference. Check endpoint, user, process, parent, command, access mask or task/account name as applicable.
3. For a cross-host sequence, compare both endpoints and the exact joined entity. Confirm the times are strictly ordered within the rule window. A capture-clock relationship is supporting evidence, not proof of event causality.
4. Use Event search to pivot on the account, task, process or endpoint. The UI states when results are truncated; narrow the search before claiming completeness.
5. Record an interpretation, uncertainty and next action. Save an assessment only after reviewing its evidence. A lab scenario name is not a ground-truth label for every event.

## A useful handoff

Include the rule and version, exact evidence IDs, source scenario, endpoints, actor/account, observed action, clock caveat, authorization questions, scope still unknown and who should act next. Export the case after saving. A second analyst should be able to reconstruct why the case was escalated without repeating every search.

The example export shows WMI process-creation evidence followed by a new-account audit event on the resolved target. Its demonstration assessment asks for authorization and ownership verification. It does not claim that a production compromise was confirmed or a containment action was taken.

## Common investigation traps

- **LSASS read rights are not proof of dumping.** The mask includes memory-read permission, but legitimate security tools can match. Inspect process identity, provenance, expected activity and other telemetry.
- **Task creation is not inherently malicious.** Validate the task action, trigger, account and approved change. A successful registration confirms creation, not intent.
- **Parent command context is not a child start event.** EP-104 has no corpus match here. Do not silently reinterpret another field to make the coverage chart look better.
- **A lower alert count is not automatically better.** Preserve suppression rationale, scope and expiry. Measure impact on reviewed cases before deployment.

## Failure handling

| Condition | Required response |
|---|---|
| Source hash mismatch | Stop; compare the archive with the pinned manifest. Do not update expected hashes merely to make a check pass. |
| Malformed rows | Inspect quarantine reasons and source positions. Fix the parser or source contract, then use a reviewed new workspace. |
| Unresolved timestamp | Preserve the raw event; do not invent an offset to force a join. |
| Case edit conflict | Keep the unsaved draft, reload the newer case and reconcile explicitly. The stale request must not overwrite newer notes. |
| Rule change | Review fixture results, corpus differences and new alert identities. Old case journals remain linked to old rule fingerprints. |

The application does not perform containment. A real environment would require authorized incident procedures, verified scope and the appropriate security owner before isolating a host or disabling an account.
