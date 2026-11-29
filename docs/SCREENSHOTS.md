# Visual evidence

These are actual renders of the working local app against the retained research corpus. The screenshots were captured by an automated browser, not drawn mockups. Case notes shown are demonstration assessments, not OTRF ground truth.

| View | Screenshot |
|---|---|
| Correlated account-creation evidence | [Investigation](screenshots/investigation.png) |
| Original captured record | [Source event](screenshots/source-event.png) |
| Task request and target registration | [Cross-host task](screenshots/task-correlation.png) |
| Persisted assessment and journal | [Case journal](screenshots/case-journal.png) |
| Search across normalized events | [Event search](screenshots/event-search.png) |
| Rule definitions and explicit coverage gap | [Detection rules](screenshots/rule-coverage.png) |
| Duplicates, unresolved time and clock disagreements | [Source quality](screenshots/source-quality.png) |
|390-pixel investigation layout | [Mobile](screenshots/mobile-investigation.png) |

[The MP4 walkthrough](recordings/walkthrough.mp4) records actual automated interactions: evidence inspection, correlation selection, case assessment, reload, conflict handling, export, search and source review. It is not footage of manual development or a production incident. The hostile-string browser fixture runs separately after recording and is not present in these images.

Capture commands and assertions are in [scripts/capture_evidence.py](../scripts/capture_evidence.py). [Browser validation](../tests/browser-validation.json) records checks and SHA-256 image hashes.
