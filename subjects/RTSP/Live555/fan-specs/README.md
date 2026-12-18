# RTSP grammar for Live555

| File | Content |
|---|---|
| `rtsp.fan` | Grammar as produced by the mining pipeline |
| `rtsp-adapted.fan` | Same grammar with the changes below |
| `rtsp.env` | Settings for testOnDemandRTSPServer |

Changed lines in `rtsp-adapted.fan` carry the comment `# [ID] see README.md`.

- **Correction**: the grammar was wrong.
- **Tolerance**: the server breaks the RFC; switched on via `TOLERATED`.

| ID | Kind | Server bug | Change | `TOLERATED` name | RFC | Quote | Reason |
|---|---|---|---|---|---|---|---|
| PFB-RTSP-C1 | Correction | - | Segments of the served path may have up to 32 characters instead of 16. | - | RFC 3986, 3.3 | "segment = *pchar" | The grammar limited segments to 16 characters, so the served path `/mpeg1or2AudioVideoTest` could not be generated. |
| PFB-RTSP-T1 | Tolerance | [x] | A SETUP that offers multicast (or no cast, which means multicast) may be answered with the same transport as unicast. | `multicast_answered_unicast` | RFC 2326, 12.39 | "A Transport request header field may contain a list of transport options acceptable to the client. In that case, the server MUST return a single option which was actually chosen."; "unicast \| multicast: mutually exclusive indication of whether unicast or multicast delivery will be attempted. Default value is multicast." | Live555 answers unicast instead of an offered option or an error (e.g. 461). |
| PFB-RTSP-T2 | Tolerance | [x] | A 400 reply and the interim replies before it may all lack CSeq. | `cseq_missing_400` | RFC 2326, 12.17 | "This field MUST be present in all requests and responses. For every RTSP request containing the given sequence number, there will be a corresponding response having the same number." | Live555 sends 400 Bad Request without CSeq. |
| PFB-RTSP-T3 | Tolerance | [x] | A reply may omit the Timestamp of the request. | `timestamp_not_echoed` | RFC 2326, 12.38 | "The server MUST echo the exact same value and MAY, if it has accurate information about this, add a floating point number indicating the number of seconds that has elapsed since it has received the request." | Live555 does not echo Timestamp. |
| PFB-RTSP-T4 | Tolerance | [x] | An unsupported method may be answered 405 instead of 501. | `unsupported_method_405` | RFC 2326, 10 | "If a server does not support a particular method, it MUST return "501 Not Implemented" and a client SHOULD not try this method again for this server." | Live555 answers 405 Method Not Allowed. |
| PFB-RTSP-T5 | Tolerance | [ ] | A new user session for the same URL may get the session ID 000022B8 again. | `session_id_fixed` | RFC 2326, 12.37 | "However, multiple "user" sessions for the same URL from the same client MUST use different session identifiers." | The PFB build sets every session ID to the fixed value 000022B8. |
