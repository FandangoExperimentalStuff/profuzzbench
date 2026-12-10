# SIP grammar for Kamailio

| File | Content |
|---|---|
| `sip.fan` | Grammar as produced by the mining pipeline |
| `sip-adapted.fan` | Same grammar with the changes below |
| `sip.env` | Settings for Kamailio |

Changed lines in `sip-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Change | `TOLERATED` name | Lines | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-SIP-T1 | Tolerance | Responses to the same request may carry different To tags (checks in `rsp_request_ok` and `rsp_breaker_ok`); adds `tolerated()` | `final_reply_twice` | 4 | RFC 3261, 8.2.6.2 | "the same tag MUST be used for all responses to that request, both final and provisional (again excepting the 100 Trying)" | When `t_relay()` fails, `kamailio-basic.cfg` answers with `sl_reply_error()` after the transaction module has already answered: two final responses (`478 …/TM`, `478 …/SL`) with different To tags. Cause is the setup, no bug report. |

