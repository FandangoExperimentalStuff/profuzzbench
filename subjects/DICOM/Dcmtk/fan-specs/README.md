# DICOM grammar for Dcmtk

| File | Content |
|---|---|
| `dicom.fan` | Grammar as produced by the mining pipeline |
| `dicom-adapted.fan` | Same grammar with the changes below |
| `dicom.env` | Settings for dcmqrscp |

Changed lines in `dicom-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the standard; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | Standard | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-DICOM-C1 | Correction | - | A-ASSOCIATE-AC Presentation Context Items are accepted in any order; each result is matched by its context ID. | - | PS3.8 7.1.1.14 | "The result values may be sent in any order."; "The order of the results may be different than the order proposed. The order need not be sorted by identifier, and the Initiator may not assume or depend upon any particular order." | The grammar expected the result for context ID 1 as the first item. |
