# DAAP grammar for forked-daapd

| File | Content |
|---|---|
| `daap.fan` | Grammar as produced by the mining pipeline |
| `daap-adapted.fan` | Same grammar with the changes below |
| `daap.env` | Settings for forked-daapd |

Changed lines in `daap-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong (a throughput correction: it could not process a received payload within the run budget).
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-DAAP-C1 | Correction | - | The body of a 200 or 206 reply with Content-Length to a song request (`GET .../items/<id>.mp3`) is dropped by the party class; the grammar checks the reply head only. | - | - | - | The songs of the setup are MP3 files of 2 to 8 MB; parsing these files is too slow. During mining the test setup used smaller audio files, which made parsing of those realistic. |
