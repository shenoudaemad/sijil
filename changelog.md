# Changelog

## v1.0.0 - 2026-12-22

First release.

- Read `.evtx` files with the Python standard library only: file header, chunks, records.
- `info`, `list`, `query`, `check`, `report` commands.
- HTML report generated from the file itself.
- `verify.py` compares record counts, record ids and timestamps against the open reference
  reader python-evtx; five real public samples match exactly.
- Known gap: event fields (EventID, Channel, Provider, EventData) are not extracted yet.
