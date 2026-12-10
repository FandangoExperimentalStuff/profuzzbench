# SIP grammar for Kamailio

| File | Content |
|---|---|
| `sip.fan` | Grammar as produced by the mining pipeline |
| `sip-adapted.fan` | Same grammar with the changes below |
| `sip.env` | Settings for Kamailio |

Changed lines in `sip-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SIP-T1 | Tolerance | [x] | A second final response to the same request may carry a different To tag. | `final_reply_twice` | RFC 3261, 17.2.2 (non-INVITE) and 8.2.6.2 | "Any other final responses passed by the TU to the server transaction MUST be discarded while in the "Completed" state."; "The same tag MUST be used for all responses to that request, both final and provisional (again excepting the 100 (Trying))." | Kamailio sends two final responses when forwarding fails (also with its default configuration). |
