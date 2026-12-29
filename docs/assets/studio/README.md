# Trace a stopped run through RailDeck

The two silent clips show the same simulated billing workflow on Linux in Chromium, captured from [RailDeck 571b32e](https://github.com/richard-devbot/RailDeck/commit/571b32ef692b2f3b5e17200dc8205d92de98a699). Use the MP4 download if your browser cannot play a clip inline.

1. [Command Deck and Agents](command-deck.mp4) — Start with the progress bar. Five of seven tasks succeeded. Open Agents and check the roles assigned to the stages. A role can appear more than once.
2. [Studio 3D](studio-3d.mp4) — Find the deployment warning in the office. The simulated deployment failed and the summary stayed queued. The warning identifies where work stopped. Diagnosing why requires the attempt records.

## How both views read a run

```mermaid
flowchart LR
    R[Workflow runtime] -->|Records task state| K[(Kernel database)]
    K -->|Selected run| P[Hub projection]
    P --> D[Command Deck]
    P --> S[Studio 3D]
    D --> A[Agents and attempts]
    S --> V[Office and stage indicators]
```

The [page routes](../../../src/raildeck/surfaces/hub/routes/pages_v11.py) and [Studio route](../../../src/raildeck/surfaces/hub/routes/studio3d.py) both call the [Hub projection](../../../src/raildeck/surfaces/hub/projection.py). Office movement is illustrative. The clips show no live deployment or autonomous client enforcement.

## Reproduce the walkthrough

Follow the [disposable workspace instructions](../../../README.md#try-it-with-a-disposable-run) with the optional Studio package from the same revision. For this capture the dry-run objective was “Review billing discounts and regression tests”. Your results may differ. Compare the run ID in both views and check the recorded state before interpreting a warning. Keep the single-use launch URL out of screen recordings.
