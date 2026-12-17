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
| PFB-DICOM-C1 | Correction | - | The Presentation Context Items of a received A-ASSOCIATE-AC are accepted in any order; which context is accepted or rejected is checked by its ID instead of by its position. | - | PS3.8 7.1.1.14 | "The result values may be sent in any order."; "The order of the results may be different than the order proposed. The order need not be sorted by identifier, and the Initiator may not assume or depend upon any particular order." | The grammar expected the result of presentation context 1 as the first item of the A-ASSOCIATE-AC (and context 1 before context 21 in the N-service association). The standard allows any order. |
| PFB-DICOM-C2 | Correction | - | A C-ECHO-RSP whose command set is split into several PDVs is also accepted in the exchanges that accepted only an unsplit one: the C-ECHO-RQ followed by an A-RELEASE-RQ, the two groups of broken C-ECHO-RQs that had no such alternative, the C-STORE-RQ interleaved with a C-ECHO-RQ, and a late reply. | - | PS3.8 Annex E.1 | "A DICOM Message is fragmented in Command Fragments and Data Fragments, each placed in a PDV."; "Therefore, encoding such as Group Number, Element Number, Value Length, etc. (as defined by the DICOM Application Entity, see ) is not guaranteed to be within the same PDV." | The grammar accepts a split C-ECHO-RSP after the plain C-ECHO-RQ, but not in these exchanges. The standard lets every message be sent in fragments. |
| PFB-DICOM-C3 | Correction | - | The Message ID Being Responded To of a received response, split or not, may repeat any Message ID element of the last command set of the request, not only the last one. | - | PS3.7 9.3.5.2, 6.3.1 | "Shall be set to the value of the Message ID (0000,0110) field used in associated C-ECHO-RQ Message."; "A Command Element Tag uniquely identifies a Command Element and shall occur at most once in a Command Set." | The grammar sends a C-ECHO-RQ that carries the Message ID twice with different values (it breaks 6.3.1 on purpose). The standard does not say which occurrence is "the Message ID field" of such a request: reading (a) the last one, as the grammar did; reading (b) either one. It makes no reaction to such a request mandatory, so the grammar must accept every reply the standard allows, and that is (b). |
