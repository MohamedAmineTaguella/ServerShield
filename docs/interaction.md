# Interaction specification

Open [the walkthrough](screens.html) locally. The first screen is Home. First run is linked from the page footer. Use Tab and Enter to navigate. The design follows the operating system theme. Its cards describe the planned information hierarchy without fabricated readings.

## Shared shell

Use an 8 px grid, 240 px sidebar, 24 px card padding, 16 px gaps and 40 px minimum controls. Let text scale. Collapse navigation at narrow widths. Keep a server selector, connection state, last observation time and pending recovery visible across screens. The selector lists status and unacknowledged alerts per server. Bind open reviews to one host. Clear selections on switch.

Use one blue accent. Pair status symbols with words such as ✓ Verified, △ Needs attention and ! Failed. Keep contrast at least 4.5 to 1 for normal text. Use logical focus order, accessible names and visible focus. Return focus after dialogs. Announce state changes without narrating every log event. Keep focus stable during refresh. Offer subtle transitions with a reduced-motion setting. Localize full messages and counts. Provide focusable definitions beside technical terms. Simple mode shows a sentence and next step. Advanced reveals paths, raw observations and timestamps.

## Standard states

| State | Display and behavior |
| --- | --- |
| Checking | Show the current check, last known time and cancellation for long reads. Never fill missing counts with zero. |
| Empty | Explain the observed period and source coverage. Clearing filters is distinct from enabling a missing source. |
| Ready | Display evidence time and scope. Charts and maps have sortable text equivalents. |
| Partial or stale | Identify the missing permission, dependency or lost connection. Keep known data dated. Disable actions requiring fresh proof. |
| Failure | Explain what failed, what remains unchanged or uncertain, and a specific recovery step. Keep the server name visible. |
| Success | Show verified effect and activity link. Offer Undo only when an inverse is available. |

## Key flows

- Home uses a score breakdown, today's grouped count and port summary above resource charts and three ranked fixes. Withhold the score until a reviewed scoring rubric and sufficient evidence exist. Fix now opens the relevant review.
- Attacks uses a filter bar above a virtualized table and optional map. Selection opens the detail pane. Retain the selected incident through new arrivals. Raw lines stay collapsed and render as plain text.
- Ports uses one row per scoped permission with inline access switch. Switch → Apply → Keep. Pending switches display the last verified state until readback. Undo and the deadline stay visible even if the user navigates away.
- Lockdown uses a single entry point into the same safety review. Show preserved paths and blocked traffic. A critical alert never skips review.
- Protection, Server, Backups and Alerts use status rows with one contextual action per row, followed by a review of impact and recovery. Settings groups preferences separately from server-wide policy changes. The activity view records actor, time, resource, before and after, verification, rollback and undo eligibility.
