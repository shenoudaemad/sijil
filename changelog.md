# Changelog

## v1.1.0 - 2026-12-23

Field extraction. The binary XML layer now resolves templates and substitution
values, so a record's own fields come out with their real values.

- `EventID`, `Channel`, `Provider` (Name and Guid), `Computer`, `TimeCreated`,
  `EventRecordID`, `Level`, `Task`, `Opcode`, `Keywords`, `Security UserID`.
- `EventData`: every `Data` element with its `Name` and value; `UserData`
  subtrees when a provider uses them instead.
- Template handling: templates defined inline in a record and templates defined
  earlier in the same chunk, nested binary XML values, arrays, GUIDs, SIDs,
  FILETIME and SYSTEMTIME values.
- `query` filters: `--event-id` (one id, a list or a range), `--channel`,
  `--provider`, `--data NAME=VALUE`, `--count`, plus the existing `--after`,
  `--before`, `--limit`.
- `list` and the HTML report now show event id, channel and provider; the report
  adds a "most frequent" summary.
- `verify.py` compares fields, not just counts: EventRecordID, EventID, Channel,
  Provider, Computer, TimeCreated and every EventData field, against python-evtx
  on five public samples: 771 records, 0 differences.
- Still missing: human-readable event message text (it lives in provider DLLs on
  Windows), live-log reading, writing or repair, a GUI.

## v1.0.0 - 2026-12-22

First release.

- Read `.evtx` files with the Python standard library only: file header, chunks, records.
- `info`, `list`, `query`, `check`, `report` commands.
- HTML report generated from the file itself.
- `verify.py` compared record counts, record ids and timestamps against the open
  reference reader python-evtx; five real public samples matched exactly.
- Known gap: event fields (EventID, Channel, Provider, EventData) were not extracted.
