# gate-delta (F11 fixture)

This gate directory intentionally contains no `*.json` receipt files — only
this status note. `ReceiptExtractor` must silently skip it (no anchor, no
error): a gate directory that exists but carries no parseable receipt is not
the same as a *missing* `gates/receipts` directory, but it is still honestly
"nothing to derive here", never a fabricated anchor.
