# P4 - Packet Capture and Analysis

- Name: Antoine Sabatier
- Email: antoinesabatier@u.boisestate.edu
- Class: CS425-001

`myapp` reads a classic pcap capture and prints one line per frame (Ethernet, ARP, IPv4, TCP, UDP), then a summary of the TCP and UDP flows. Every length comes from the headers, every byte is checked before it is read, and a broken capture gets exit code 2 with a message saying where the problem is.

```bash
make all                                   # debug, release, test and debug-test builds
./build/release/myapp p4-captures/day-in-the-life.pcap
./build/release/myapp -s p4-captures/day-in-the-life.pcap   # flow summary only
make check                                 # Unity tests (runs the existing build; make test first)
make report                                # tests plus gcovr coverage
make leak && make leak-test                # AddressSanitizer with leak detection
```

## Design

The program is three layers, each allowed to use only the one below it. All three are declared in `src/lab.h`, in three sections.

**Layer 1, the pcap reader (`src/pcap.c`).** It works on a buffer already in memory and never opens a file. `pcap_open()` checks the 24 byte file header and learns the byte order from the magic number (`0xa1b2c3d4` read little or big endian). `pcap_next()` returns one record at a time. Before it reads anything it checks that the 16 byte record header and then `caplen` bytes of data are inside the buffer, and that `caplen` is not more than the original length. Every check is written `need > remaining`, so nothing can wrap. Multi-byte fields are built with shifts by `get_u16()` and `get_u32()`, never by casting a pointer to a struct, so alignment and host byte order don't matter. Errors are an enum. `pcap_error_message()` turns one into the text `main` prints, with `at frame N` for a record or a `file header:` prefix for the file header.

**Layer 2, the parsers (`src/parse.c`).** There is one parser per header (`eth_parse`, `arp_parse`, `ipv4_parse`, `tcp_parse`, `udp_parse`). Each takes `(const uint8_t *p, size_t len)` plus a struct to fill, and returns `HDR_OK` or the reason it failed. This layer also has the Internet checksum (a `uint32_t` sum, folded until no carry is left, an odd last byte taken as the high byte, the pseudo header for TCP and UDP) and the formatters for MAC addresses, IPv4 addresses and TCP flags. The formatters write into caller buffers whose sizes are named constants, so they cannot fail. The layer does no I/O and no allocation. Two lengths are kept apart throughout. "By the headers" is what the IPv4 total length, the IHL, the TCP data offset and the UDP length say. "Captured" is what is actually in the buffer. Bytes past the IPv4 total length are Ethernet padding and are ignored.

**Layer 3, the report (`src/report.c`).** `decode_frame()` applies the spec's malformed-frame rules in order (steps 1 to 8) and produces the description text. A frame is never a reason to stop. The flow table is a growing array kept in first-seen order. A flow is the protocol plus both endpoints, matched in either direction, and side A is the source of its first packet. `run_report()` walks the records, prints the lines to a `FILE *out`, and writes messages to a `FILE *err`. It returns the exit code, which is what lets the tests run it on `tmpfile()`s. Times are integer microseconds in `int64_t` with a borrow when the microseconds go negative, with no floating point anywhere.

**`src/main.c`** parses the arguments with POSIX `getopt` (`-s` and exactly one capture), reads the file into a buffer of exactly its size, calls `run_report()` and returns its exit code: 0 for success, 1 for a usage error, 2 for a file that can't be read or isn't a well formed pcap. With no arguments it prints the usage on stdout and exits 0.

### Testing

- `tests/lab-test.c` has 88 Unity tests. They use byte arrays only, never capture files: hand-built headers and frames, plus real frames copied from the captures with `xxd` (`tests/vectors.h`, including all 23 frames of `malformed.pcap`). Report tests run `run_report()` into `tmpfile()`, `/dev/full` and a read-only stream to cover write errors.
- Coverage is 100% of lines (444/444) and branches (206/206) in the three layers. There are four exclusions, all on library calls that can't be made to fail: `snprintf` in `pcap_error_message`, `vsnprintf` in the description formatter, `snprintf` in `fmt_reltime`, and `realloc` in the flow table. `main.c` is left out of coverage by the starter Makefile.
- To check the tests themselves, I planted 16 bugs one at a time and the tests caught every one. They included a removed bounds check, an off-by-one, the odd checksum byte added low, a single carry fold, padding counted as payload, the snaplen exception ignored, TCP `len` from the frame, and flows not matched in reverse.
- `make leak` and `make leak-test` are clean, as are valgrind on the release build and `gcc -fanalyzer`. There are no warnings with `-Wall -Wextra -Wpedantic -Wshadow -Wconversion` on gcc 11, 14 and 15, with C11, C17 and C23.

## Wireshark

### Flows in `day-in-the-life.pcap`

| Flow                                         | Our packets | Our bytes | Wireshark packets | Wireshark bytes |
|----------------------------------------------|------------:|----------:|------------------:|----------------:|
| UDP 0.0.0.0:68 <> 255.255.255.255:67         | 2           | 684       | 2                 | 684             |
| UDP 68.85.2.1:67 <> 255.255.255.255:68       | 2           | 684       | 2                 | 684             |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53     | 2           | 164       | 2                 | 164             |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80   | 13          | 4403      | 13                | 4403            |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1           | 82        | 1                 | 82              |

Wireshark numbers are from `tshark -r p4-captures/day-in-the-life.pcap -q -z conv,udp -z conv,tcp` (TShark 5.0.0), the same data as Statistics > Conversations. Both count whole captured frames, so every flow matches.

### What I compared, and what disagreed

Before opening the GUI, I checked every frame of all three good captures against tshark 3.4.10 on Onyx, with checksum validation on and relative sequence numbers off. A throwaway script built the expected `myapp` line for each frame from tshark's fields alone. To make sure a clean diff meant something, I changed one `cksum=bad` to `ok` in a copy of our output, and the comparison caught it. `day-in-the-life.pcap`, its big-endian copy and `snaplen.pcap` came out identical, flow summary included. tcpdump found the same single bad checksum. Nothing in the parser had to change. The differences below are all places where Wireshark shows something else on purpose.

**`malformed.pcap`: tshark departs from the spec in five frames, and the spec wins.** The spec defines this program's output, and `malformed.txt` is the expected answer. Wireshark is built to show as much as it can of damaged traffic, while the spec asks for one verdict per frame at the first problem.

- **Frame 2:** tshark accepts an ARP hardware length of 8 and calls it an "ARP Announcement". The spec only accepts Ethernet/IPv4 ARP (hardware length 6, protocol length 4), so this is `malformed ARP`.
- **Frame 4:** tshark names opcode 3 "RARP". The spec prints any opcode other than request or reply as `ARP op=3`.
- **Frame 9:** tshark keeps decoding the UDP datagram after the IPv4 total length runs past the captured bytes. The spec stops at that point: `malformed IPv4`.
- **Frame 10:** tshark keeps decoding after a bad IPv4 header checksum. The spec stops at `bad-header-cksum` and does not look at the transport header.
- **Frame 21:** tshark reads EtherType `0x0026` as an 802.3 length field and decodes the frame as STP. The spec prints anything other than `0x0800` or `0x0806` as `Ethernet type=0x0026`.

**Window: raw 1050 and 502 against Wireshark's 268800 and 64256.** In the handshake the laptop sent window scale 7 (frame 10) and the server sent window scale 8 (frame 11). After that Wireshark multiplies the window field by the scale. It shows 268800 = 1050 × 256 for the server and 64256 = 502 × 128 for the laptop. The spec asks for the raw field, so we print `win=1050` and `win=502`. Those match Wireshark's "Window" (`tcp.window_size_value`), not its "Calculated window size".

**Sequence numbers: raw against relative.** Wireshark shows sequence numbers relative to each side's first one by default. For example, frame 16 is `seq=1461` in Wireshark and `seq=2215468694` in our output. With **Relative sequence numbers** turned off, or in the **Sequence Number (raw)** field, every frame matches: frame 10 is `seq=3127851020`, frame 11 is `seq=2215467233 ack=3127851021`, and frame 19 is `ack=2215469350`.

**`snaplen.pcap` frame 15: the bad checksum can't be seen there.** Wireshark marks the frame "Packet size limited during capture". Only 96 of its 1514 bytes were saved. The headers say the segment holds 1460 bytes of data, so we print `len=1460`. The checksum covers all 1460 bytes, though, and only 42 of them are in the file, so it can't be verified: `cksum=partial`. This is the same segment that is `cksum=bad` in `day-in-the-life.pcap` (checksum field `0xf96c`, should be `0xf56c`), and the corruption is in the bytes the snaplen cut off. Wireshark can't verify it either and leaves it "Unverified".

**Bugs found while building it.** Neither tool found a mistake in the parser's output. The real bugs came from testing the tests and the tools.

- **AddressSanitizer couldn't see over-reads inside the file buffer.** `main.c` read the whole capture into one allocation, growing it in 64 KiB steps. A parser reading past the end of a frame landed in the next record's bytes, and a read past the end of the file landed in unused capacity. Both are inside the allocation, so ASan and valgrind stayed quiet. I found this by deliberately removing the "IHL runs past the capture" check from `ipv4_parse()` and running ASan over every truncation and 3000 random mutations of each capture. Nothing was reported, even though the parser was now reading bytes it had not checked. **Fix:** `read_file()` now shrinks the buffer to exactly the file's size, so a read past the end of the capture is outside the allocation and crashes under ASan. For the robustness pass (about 148,000 runs, no findings), a separate driver also copied each frame into its own allocation of exactly `caplen` bytes. With both changes, the planted bug was reported 488 times.
- **The Unity tests catch planted bugs.** All 16 bugs listed under Testing were caught. Removing the record-length check in `pcap_next()` is caught as a crash: under `make leak-test`, ASan reports a stack-buffer-overflow in `test_error_message_with_frame`.
- **A wrong test, not wrong code.** I expected `cksum=partial` for a snapped UDP frame. The datagram was in fact complete, and only the IPv4 total length was longer than the capture, so the parser was right to say `ok`. I fixed the test.
- **A missing test.** Coverage showed that one direction of the flow-key comparison was never exercised, so I added a test for it.

### Questions

**Why do the first DHCP messages come from `0.0.0.0` and go to `255.255.255.255`?** Frames 1 to 4 are DHCP Discover, Offer, Request and ACK. When the laptop sends frames 1 and 3 it has no IP address yet, because that is what DHCP is for. It also doesn't know where the DHCP server is. So it uses `0.0.0.0`, which means "this host, address unknown", as its source, and sends to the limited broadcast address so that any server on the link hears it. The server's replies (frames 2 and 4, from `68.85.2.1:67`) also go to `255.255.255.255`. The client has not configured the offered address yet and can't answer ARP for it, so a unicast reply might not reach it.

**The ARP request is 42 bytes and the reply is 60. Why?** Frame 6, the request, is 14 bytes of Ethernet plus 28 bytes of ARP, which is 42. It was captured on the laptop on its way out, before the network card padded it to Ethernet's 60 byte minimum (64 with the FCS, which captures don't include). Frame 7, the reply, came in off the wire from the router, so it already carries 18 bytes of padding. Our parser reads the 28 ARP bytes and ignores the rest.

**Which frame has a bad checksum, and what did TCP do about it?** **Frame 15** (server to laptop, `seq=2215467234`, 1460 bytes, the first segment of the HTTP response) has `cksum=bad`. The laptop's TCP threw it away without acknowledging it.

- **Frame 16** (`seq=2215468694`, 656 bytes) arrived intact but out of order.
- **Frame 17** is a duplicate ACK. It still says `ack=2215467234`, with a SACK block covering frame 16's bytes, which tells the server "I have the later data, but the 1460 bytes before it are missing".
- **Frame 18**, about 230 ms after frame 15, retransmits the same 1460 bytes with a correct checksum.
- **Frame 19** acknowledges `2215469350`, covering frames 18 and 16 at once, because frame 16 was already being held.

**What is frame 24, and what made the router send it?** Frame 24 is an ICMP Time Exceeded message (type 11, code 0, "TTL exceeded in transit") from the router `68.85.2.1` to the laptop. We print `IPv4 68.85.2.1 > 68.85.2.101 proto=1` because ICMP is not decoded. It was triggered by **frame 23**, a traceroute probe: UDP to `64.233.169.105` port 33434, sent with a TTL of 1 and a Record Route IP option (which is why its IHL is 7). The first router decremented the TTL to 0, dropped the probe, and sent back the probe's IP header and first 8 UDP bytes inside the ICMP message, so the laptop learns the address of hop 1.

## Known Bugs or Issues

None known. Some deliberate behaviours that the spec leaves open:

- A TCP segment with no flags set prints `[none]`.
- A UDP checksum field of 0 prints `cksum=none`, even in a snapped frame.
- Running out of memory, or failing to write the output, also exits 2 with a message.
- A capture with no frames prints only the blank line before the (empty) summary.
- In a snapped frame whose IPv4 or TCP header itself was cut off, the header is reported as malformed.
- The minor version and the file's snaplen are not checked, because they are not on the spec's list.
- ICMP and IPv6 are not decoded. IPv6 frames show as `Ethernet type=0x86dd`.

## Experience

The parsing itself was the easy part. Once the headers were laid out with named offsets, each parser was a few bounds checks and some shifts. Most of the time went into the edges: the malformed-frame rules had to be applied in exactly the spec's order, and the difference between the length the headers claim and the length actually captured shows up everywhere (Ethernet padding, snapped frames, `cksum=partial`).

Splitting the program into three layers that only work on buffers paid off. It meant every test could be a byte array instead of a capture file, which is how I got to full coverage without fighting I/O. The most useful lesson was that clean sanitizer runs don't prove much on their own: ASan stayed quiet over a planted over-read until the file buffer was sized exactly. Planting bugs on purpose turned out to be the quickest way to find out whether the tests and tools were actually checking anything.

Comparing against tshark frame by frame was worth it too. It confirmed the output, and where tshark disagreed on `malformed.pcap` it forced me to work out why, which was always Wireshark trying to decode as much as possible while the spec stops at the first problem.
