# AGENTS.md — TinyAudit

## Project Context
Single-page website health checker. Enter URL → 8 checks → score/100. Dark theme.

## Visual Conventions
- Dark theme: #0e0f0d background, #f2f0e8 text
- Accent: teal #56b6a7
- Status colors: green #6ccf87 (pass), yellow #e8b950 (warn), red #ef6b61 (fail)
- Font: Inter (body), JetBrains Mono (code)
- Mobile-first responsive

## Design Direction for Sprint 2
- Each check card should have a subtle icon (checkmark, X, warning triangle)
- Progress during scan should tick off checks visually as they complete (already has this concept)
- Score number should animate counting up on load
- Add radar/spider chart showing strengths/weaknesses
- Recommendations section should be visually prioritized (most critical first)
- Print-friendly report layout
- Mobile: collapse check details by default on small screens
