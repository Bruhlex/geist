# WebSocket

An upgrade to WebSocket is one exchange: the request, the site's `101`, and then, for as
long as the connection lasts, its frames. They are read off the bytes as these are copied
from one side to the other, **after** they were sent on: the recording sees the
connection and has no say in it. Nothing is unmasked, joined, inflated or held back on the
wire, a frame larger than anything the proxy keeps passes like any other, and when the
frames cannot be written (disk full) the connection goes on and the exchange says
`recording failed`.

```
geist show latest 12          # the exchange; its text ends with the list of messages
geist show latest 12 --ws     # the messages alone, all of them
curl -s http://127.0.0.1:7777/sessions/active/entries/12/websocket | jq '.[] | select(.side == "server") | .content'
```

```
=== WEBSOCKET (the frames as they passed are in raw/ws/000012.jsonl)
15:04:05.120  >>> #0  text  39 bytes
{"type":"subscribe","channel":"orders"}
15:04:05.180  <<< #1  text  11 bytes
{"ok":true}
15:04:09.000  <<< #2  binary  3145728 bytes  (cut: 1048576 bytes of it are here, the frames have what was recorded)
[binary] 00 ff 00 10 4a 46 49 46 00 01 01 00 00 01 00 01 00 00 ff db 00 43 00 08 06 06 07 06 05 08 07 07 …
15:04:30.000  >>> #3  close  1000 "bye"
```

`>>>` is from the client, `<<<` from the site; the number counts messages over both
directions, the size is the payload's on the wire (compressed, if it was). A message is a
data frame with its continuations, or a control frame (ping, pong, close). Text is shown
on one line (line breaks as `\n`), its first 4096 bytes; a message compressed with
permessage-deflate is shown inflated. The list in `http/NNNNNN.txt` is written when the
connection ends and holds the messages of its first 2000 frames, up to 256 kB of text (it
says when there are more); `show` of an exchange that is still open makes the same list
from what has passed so far, and `--ws` lists every message.

**The record** is `raw/ws/NNNNNN.jsonl`, NNNNNN being the exchange's number: one line per
frame, appended as the frame has passed, so it is complete up to the moment the proxy is
killed.

```json
{"t":"2026-11-30T15:04:05.120+01:00","dir":"in","opcode":"text","fin":true,"rsv1":false,"masked":true,"length":5,"payload_b64":"aGVsbG8=","truncated":false}
```

- `dir` is `in` from the client and `out` from the site, as everywhere in a session.
- `opcode` is `text`, `binary`, `continuation`, `close`, `ping`, `pong`, or a reserved one
  by its number (`0x3`). `rsv1` on the first frame of a message means it is compressed
  when permessage-deflate was agreed.
- `payload_b64` is the payload with the mask taken off and nothing else done to it: **not
  inflated, fragments not joined**. At most 1 MiB of a frame is kept; `length` is always
  the real length, and `truncated` says that the two differ.
- `t` is when the frame had passed in full.

The index gets two lines with the exchange's `seq`, between its `begin` and its `http`
line:

```
{"kind":"ws","seq":12,"event":"open","extensions":"permessage-deflate; client_max_window_bits"}
{"kind":"ws","seq":12,"event":"close","frames_in":40,"frames_out":38,"bytes_in":5120,"bytes_out":80211,"code":1000,"reason":""}
```

`extensions` is the site's `Sec-WebSocket-Extensions` (empty when it sent none);
`frames_*` and `bytes_*` count frames and their payload bytes, `in` from the client;
`code` and `reason` are those of the first close frame, from whichever side, and `null`
when the connection ended without one (a close frame without a code is `1005`, as the RFC
reads it). The `close` line is written however the connection ends, also when the proxy
is stopped; after `kill -9` it is missing and the frames are there.

**Messages** are made from the frames when they are asked for (the list above, the Data
API), never stored: fragments are joined, and with permessage-deflate each direction is
inflated with a window that lasts from message to message, as the two sides do it. A
message that does not inflate is given as its bytes and marked (`still compressed`,
`"compressed":true`), and so is one of which a frame was cut at 1 MiB (its window is lost
with it; later messages of that direction that lean on it do not inflate either, or
inflate to something else — deflate cannot always tell). One message is inflated to at
most 16 MiB.

What this does not do: the upgrade request leaves through the proxy's own TLS client, not
the browser profile (the exchange's `upstream` says `plain:rustls` or `plain:tcp`).
Bytes that are not frames end the reading of that direction for good (the exchange's note
says how many were not recorded); they are forwarded all the same. An upgrade to anything
but `websocket`, and WebSocket over HTTP/2 (RFC 8441, which the proxy does not offer), is
not read. Reading a session's messages takes the whole `raw/ws` file into memory.
