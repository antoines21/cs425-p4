# Submission Report

- Submission generated at 12/04/2026 at 23:20:06

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/pcap.c -o build/debug/pcap.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/parse.c -o build/debug/parse.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/report.c -o build/debug/report.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/pcap.c.o build/debug/main.c.o build/debug/parse.c.o build/debug/report.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/pcap.c -o build/release/pcap.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/parse.c -o build/release/parse.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/report.c -o build/release/report.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/pcap.c.o build/release/main.c.o build/release/parse.c.o build/release/report.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/pcap.c -o build/tests/pcap.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/parse.c -o build/tests/parse.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/report.c -o build/tests/report.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/pcap.c.o build/tests/main.c.o build/tests/parse.c.o build/tests/report.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/pcap.c -o build/debug-test/pcap.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/parse.c -o build/debug-test/parse.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/report.c -o build/debug-test/report.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/pcap.c.o build/debug-test/main.c.o build/debug-test/parse.c.o build/debug-test/report.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1674:test_get_u16_both_orders:PASS
tests/lab-test.c:1675:test_get_u32_both_orders:PASS
tests/lab-test.c:1677:test_open_valid_le_header:PASS
tests/lab-test.c:1678:test_open_valid_be_header:PASS
tests/lab-test.c:1679:test_open_minor_version_not_checked:PASS
tests/lab-test.c:1680:test_open_header_cut_at_every_length:PASS
tests/lab-test.c:1681:test_open_empty_null_buffer:PASS
tests/lab-test.c:1682:test_open_bad_magic:PASS
tests/lab-test.c:1683:test_open_pcapng_magic:PASS
tests/lab-test.c:1684:test_open_wrong_version:PASS
tests/lab-test.c:1685:test_open_wrong_linktype:PASS
tests/lab-test.c:1687:test_next_zero_records:PASS
tests/lab-test.c:1688:test_next_two_records_le:PASS
tests/lab-test.c:1689:test_next_two_records_be:PASS
tests/lab-test.c:1690:test_next_snaplen_record_accepted:PASS
tests/lab-test.c:1691:test_next_zero_length_record:PASS
tests/lab-test.c:1692:test_next_record_header_cut:PASS
tests/lab-test.c:1693:test_next_record_data_cut:PASS
tests/lab-test.c:1694:test_next_record_huge_caplen:PASS
tests/lab-test.c:1695:test_next_caplen_greater_than_origlen:PASS
tests/lab-test.c:1697:test_strerror_every_status:PASS
tests/lab-test.c:1698:test_error_message_with_frame:PASS
tests/lab-test.c:1699:test_error_message_file_header_has_no_frame:PASS
tests/lab-test.c:1700:test_error_message_longest_fits:PASS
tests/lab-test.c:1702:test_eth_short:PASS
tests/lab-test.c:1703:test_eth_exactly_14_bytes:PASS
tests/lab-test.c:1704:test_eth_padded_arp_reply:PASS
tests/lab-test.c:1705:test_eth_other_type:PASS
tests/lab-test.c:1706:test_arp_short:PASS
tests/lab-test.c:1707:test_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1708:test_arp_request_real:PASS
tests/lab-test.c:1709:test_arp_reply_real:PASS
tests/lab-test.c:1710:test_arp_other_opcode:PASS
tests/lab-test.c:1711:test_ipv4_short:PASS
tests/lab-test.c:1712:test_ipv4_bad_version:PASS
tests/lab-test.c:1713:test_ipv4_ihl_under_5:PASS
tests/lab-test.c:1714:test_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1715:test_ipv4_total_length_shorter_than_header:PASS
tests/lab-test.c:1716:test_ipv4_total_length_past_capture:PASS
tests/lab-test.c:1717:test_ipv4_snaplen_frame:PASS
tests/lab-test.c:1718:test_ipv4_padding_ignored:PASS
tests/lab-test.c:1719:test_ipv4_with_options:PASS
tests/lab-test.c:1720:test_ipv4_header_checksum:PASS
tests/lab-test.c:1721:test_ipv4_fragments:PASS
tests/lab-test.c:1722:test_ipv4_other_protocol:PASS
tests/lab-test.c:1723:test_tcp_short:PASS
tests/lab-test.c:1724:test_tcp_data_offset_under_5:PASS
tests/lab-test.c:1725:test_tcp_header_past_capture:PASS
tests/lab-test.c:1726:test_tcp_syn_real:PASS
tests/lab-test.c:1727:test_tcp_checksum_detects_changes:PASS
tests/lab-test.c:1728:test_tcp_padded_frame_real:PASS
tests/lab-test.c:1729:test_tcp_snapped_is_partial:PASS
tests/lab-test.c:1730:test_tcp_valid_synthetic:PASS
tests/lab-test.c:1731:test_udp_short:PASS
tests/lab-test.c:1732:test_udp_length_under_8:PASS
tests/lab-test.c:1733:test_udp_length_past_ip_payload:PASS
tests/lab-test.c:1734:test_udp_length_checked_against_headers_not_capture:PASS
tests/lab-test.c:1735:test_udp_dns_real:PASS
tests/lab-test.c:1736:test_udp_checksum_none:PASS
tests/lab-test.c:1737:test_csum_odd_length:PASS
tests/lab-test.c:1738:test_csum_carries_more_than_once:PASS
tests/lab-test.c:1739:test_csum_large_accumulator_does_not_wrap:PASS
tests/lab-test.c:1740:test_csum_empty:PASS
tests/lab-test.c:1741:test_cksum_str:PASS
tests/lab-test.c:1742:test_fmt_mac:PASS
tests/lab-test.c:1743:test_fmt_ipv4:PASS
tests/lab-test.c:1744:test_fmt_tcp_flags:PASS
tests/lab-test.c:1746:test_decode_malformed_capture_frames:PASS
tests/lab-test.c:1747:test_decode_real_frames:PASS
tests/lab-test.c:1748:test_decode_flow_fields:PASS
tests/lab-test.c:1749:test_decode_ipv6_and_no_flags:PASS
tests/lab-test.c:1750:test_decode_snapped_flag_comes_from_lengths:PASS
tests/lab-test.c:1751:test_time_diff_usec:PASS
tests/lab-test.c:1752:test_fmt_reltime:PASS
tests/lab-test.c:1753:test_flow_both_directions:PASS
tests/lab-test.c:1754:test_flow_first_seen_from_server_side:PASS
tests/lab-test.c:1755:test_flow_distinct_keys:PASS
tests/lab-test.c:1756:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1757:test_flow_table_limit:PASS
tests/lab-test.c:1758:test_flow_table_print:PASS
tests/lab-test.c:1759:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1760:test_report_small_capture:PASS
tests/lab-test.c:1761:test_report_summary_only:PASS
tests/lab-test.c:1762:test_report_truncated_capture:PASS
tests/lab-test.c:1763:test_report_bad_file_header:PASS
tests/lab-test.c:1764:test_report_empty_capture:PASS
tests/lab-test.c:1765:test_report_flow_cannot_be_stored:PASS
tests/lab-test.c:1766:test_report_write_errors:PASS

-----------------------
88 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1674:test_get_u16_both_orders:PASS
tests/lab-test.c:1675:test_get_u32_both_orders:PASS
tests/lab-test.c:1677:test_open_valid_le_header:PASS
tests/lab-test.c:1678:test_open_valid_be_header:PASS
tests/lab-test.c:1679:test_open_minor_version_not_checked:PASS
tests/lab-test.c:1680:test_open_header_cut_at_every_length:PASS
tests/lab-test.c:1681:test_open_empty_null_buffer:PASS
tests/lab-test.c:1682:test_open_bad_magic:PASS
tests/lab-test.c:1683:test_open_pcapng_magic:PASS
tests/lab-test.c:1684:test_open_wrong_version:PASS
tests/lab-test.c:1685:test_open_wrong_linktype:PASS
tests/lab-test.c:1687:test_next_zero_records:PASS
tests/lab-test.c:1688:test_next_two_records_le:PASS
tests/lab-test.c:1689:test_next_two_records_be:PASS
tests/lab-test.c:1690:test_next_snaplen_record_accepted:PASS
tests/lab-test.c:1691:test_next_zero_length_record:PASS
tests/lab-test.c:1692:test_next_record_header_cut:PASS
tests/lab-test.c:1693:test_next_record_data_cut:PASS
tests/lab-test.c:1694:test_next_record_huge_caplen:PASS
tests/lab-test.c:1695:test_next_caplen_greater_than_origlen:PASS
tests/lab-test.c:1697:test_strerror_every_status:PASS
tests/lab-test.c:1698:test_error_message_with_frame:PASS
tests/lab-test.c:1699:test_error_message_file_header_has_no_frame:PASS
tests/lab-test.c:1700:test_error_message_longest_fits:PASS
tests/lab-test.c:1702:test_eth_short:PASS
tests/lab-test.c:1703:test_eth_exactly_14_bytes:PASS
tests/lab-test.c:1704:test_eth_padded_arp_reply:PASS
tests/lab-test.c:1705:test_eth_other_type:PASS
tests/lab-test.c:1706:test_arp_short:PASS
tests/lab-test.c:1707:test_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1708:test_arp_request_real:PASS
tests/lab-test.c:1709:test_arp_reply_real:PASS
tests/lab-test.c:1710:test_arp_other_opcode:PASS
tests/lab-test.c:1711:test_ipv4_short:PASS
tests/lab-test.c:1712:test_ipv4_bad_version:PASS
tests/lab-test.c:1713:test_ipv4_ihl_under_5:PASS
tests/lab-test.c:1714:test_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1715:test_ipv4_total_length_shorter_than_header:PASS
tests/lab-test.c:1716:test_ipv4_total_length_past_capture:PASS
tests/lab-test.c:1717:test_ipv4_snaplen_frame:PASS
tests/lab-test.c:1718:test_ipv4_padding_ignored:PASS
tests/lab-test.c:1719:test_ipv4_with_options:PASS
tests/lab-test.c:1720:test_ipv4_header_checksum:PASS
tests/lab-test.c:1721:test_ipv4_fragments:PASS
tests/lab-test.c:1722:test_ipv4_other_protocol:PASS
tests/lab-test.c:1723:test_tcp_short:PASS
tests/lab-test.c:1724:test_tcp_data_offset_under_5:PASS
tests/lab-test.c:1725:test_tcp_header_past_capture:PASS
tests/lab-test.c:1726:test_tcp_syn_real:PASS
tests/lab-test.c:1727:test_tcp_checksum_detects_changes:PASS
tests/lab-test.c:1728:test_tcp_padded_frame_real:PASS
tests/lab-test.c:1729:test_tcp_snapped_is_partial:PASS
tests/lab-test.c:1730:test_tcp_valid_synthetic:PASS
tests/lab-test.c:1731:test_udp_short:PASS
tests/lab-test.c:1732:test_udp_length_under_8:PASS
tests/lab-test.c:1733:test_udp_length_past_ip_payload:PASS
tests/lab-test.c:1734:test_udp_length_checked_against_headers_not_capture:PASS
tests/lab-test.c:1735:test_udp_dns_real:PASS
tests/lab-test.c:1736:test_udp_checksum_none:PASS
tests/lab-test.c:1737:test_csum_odd_length:PASS
tests/lab-test.c:1738:test_csum_carries_more_than_once:PASS
tests/lab-test.c:1739:test_csum_large_accumulator_does_not_wrap:PASS
tests/lab-test.c:1740:test_csum_empty:PASS
tests/lab-test.c:1741:test_cksum_str:PASS
tests/lab-test.c:1742:test_fmt_mac:PASS
tests/lab-test.c:1743:test_fmt_ipv4:PASS
tests/lab-test.c:1744:test_fmt_tcp_flags:PASS
tests/lab-test.c:1746:test_decode_malformed_capture_frames:PASS
tests/lab-test.c:1747:test_decode_real_frames:PASS
tests/lab-test.c:1748:test_decode_flow_fields:PASS
tests/lab-test.c:1749:test_decode_ipv6_and_no_flags:PASS
tests/lab-test.c:1750:test_decode_snapped_flag_comes_from_lengths:PASS
tests/lab-test.c:1751:test_time_diff_usec:PASS
tests/lab-test.c:1752:test_fmt_reltime:PASS
tests/lab-test.c:1753:test_flow_both_directions:PASS
tests/lab-test.c:1754:test_flow_first_seen_from_server_side:PASS
tests/lab-test.c:1755:test_flow_distinct_keys:PASS
tests/lab-test.c:1756:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1757:test_flow_table_limit:PASS
tests/lab-test.c:1758:test_flow_table_print:PASS
tests/lab-test.c:1759:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1760:test_report_small_capture:PASS
tests/lab-test.c:1761:test_report_summary_only:PASS
tests/lab-test.c:1762:test_report_truncated_capture:PASS
tests/lab-test.c:1763:test_report_bad_file_header:PASS
tests/lab-test.c:1764:test_report_empty_capture:PASS
tests/lab-test.c:1765:test_report_flow_cannot_be_stored:PASS
tests/lab-test.c:1766:test_report_write_errors:PASS

-----------------------
88 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/parse.c                                    182      182   100%
src/pcap.c                                      89       89   100%
src/report.c                                   174      174   100%
------------------------------------------------------------------------------
TOTAL                                          445      445   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1674:test_get_u16_both_orders:PASS
tests/lab-test.c:1675:test_get_u32_both_orders:PASS
tests/lab-test.c:1677:test_open_valid_le_header:PASS
tests/lab-test.c:1678:test_open_valid_be_header:PASS
tests/lab-test.c:1679:test_open_minor_version_not_checked:PASS
tests/lab-test.c:1680:test_open_header_cut_at_every_length:PASS
tests/lab-test.c:1681:test_open_empty_null_buffer:PASS
tests/lab-test.c:1682:test_open_bad_magic:PASS
tests/lab-test.c:1683:test_open_pcapng_magic:PASS
tests/lab-test.c:1684:test_open_wrong_version:PASS
tests/lab-test.c:1685:test_open_wrong_linktype:PASS
tests/lab-test.c:1687:test_next_zero_records:PASS
tests/lab-test.c:1688:test_next_two_records_le:PASS
tests/lab-test.c:1689:test_next_two_records_be:PASS
tests/lab-test.c:1690:test_next_snaplen_record_accepted:PASS
tests/lab-test.c:1691:test_next_zero_length_record:PASS
tests/lab-test.c:1692:test_next_record_header_cut:PASS
tests/lab-test.c:1693:test_next_record_data_cut:PASS
tests/lab-test.c:1694:test_next_record_huge_caplen:PASS
tests/lab-test.c:1695:test_next_caplen_greater_than_origlen:PASS
tests/lab-test.c:1697:test_strerror_every_status:PASS
tests/lab-test.c:1698:test_error_message_with_frame:PASS
tests/lab-test.c:1699:test_error_message_file_header_has_no_frame:PASS
tests/lab-test.c:1700:test_error_message_longest_fits:PASS
tests/lab-test.c:1702:test_eth_short:PASS
tests/lab-test.c:1703:test_eth_exactly_14_bytes:PASS
tests/lab-test.c:1704:test_eth_padded_arp_reply:PASS
tests/lab-test.c:1705:test_eth_other_type:PASS
tests/lab-test.c:1706:test_arp_short:PASS
tests/lab-test.c:1707:test_arp_not_ipv4_over_ethernet:PASS
tests/lab-test.c:1708:test_arp_request_real:PASS
tests/lab-test.c:1709:test_arp_reply_real:PASS
tests/lab-test.c:1710:test_arp_other_opcode:PASS
tests/lab-test.c:1711:test_ipv4_short:PASS
tests/lab-test.c:1712:test_ipv4_bad_version:PASS
tests/lab-test.c:1713:test_ipv4_ihl_under_5:PASS
tests/lab-test.c:1714:test_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1715:test_ipv4_total_length_shorter_than_header:PASS
tests/lab-test.c:1716:test_ipv4_total_length_past_capture:PASS
tests/lab-test.c:1717:test_ipv4_snaplen_frame:PASS
tests/lab-test.c:1718:test_ipv4_padding_ignored:PASS
tests/lab-test.c:1719:test_ipv4_with_options:PASS
tests/lab-test.c:1720:test_ipv4_header_checksum:PASS
tests/lab-test.c:1721:test_ipv4_fragments:PASS
tests/lab-test.c:1722:test_ipv4_other_protocol:PASS
tests/lab-test.c:1723:test_tcp_short:PASS
tests/lab-test.c:1724:test_tcp_data_offset_under_5:PASS
tests/lab-test.c:1725:test_tcp_header_past_capture:PASS
tests/lab-test.c:1726:test_tcp_syn_real:PASS
tests/lab-test.c:1727:test_tcp_checksum_detects_changes:PASS
tests/lab-test.c:1728:test_tcp_padded_frame_real:PASS
tests/lab-test.c:1729:test_tcp_snapped_is_partial:PASS
tests/lab-test.c:1730:test_tcp_valid_synthetic:PASS
tests/lab-test.c:1731:test_udp_short:PASS
tests/lab-test.c:1732:test_udp_length_under_8:PASS
tests/lab-test.c:1733:test_udp_length_past_ip_payload:PASS
tests/lab-test.c:1734:test_udp_length_checked_against_headers_not_capture:PASS
tests/lab-test.c:1735:test_udp_dns_real:PASS
tests/lab-test.c:1736:test_udp_checksum_none:PASS
tests/lab-test.c:1737:test_csum_odd_length:PASS
tests/lab-test.c:1738:test_csum_carries_more_than_once:PASS
tests/lab-test.c:1739:test_csum_large_accumulator_does_not_wrap:PASS
tests/lab-test.c:1740:test_csum_empty:PASS
tests/lab-test.c:1741:test_cksum_str:PASS
tests/lab-test.c:1742:test_fmt_mac:PASS
tests/lab-test.c:1743:test_fmt_ipv4:PASS
tests/lab-test.c:1744:test_fmt_tcp_flags:PASS
tests/lab-test.c:1746:test_decode_malformed_capture_frames:PASS
tests/lab-test.c:1747:test_decode_real_frames:PASS
tests/lab-test.c:1748:test_decode_flow_fields:PASS
tests/lab-test.c:1749:test_decode_ipv6_and_no_flags:PASS
tests/lab-test.c:1750:test_decode_snapped_flag_comes_from_lengths:PASS
tests/lab-test.c:1751:test_time_diff_usec:PASS
tests/lab-test.c:1752:test_fmt_reltime:PASS
tests/lab-test.c:1753:test_flow_both_directions:PASS
tests/lab-test.c:1754:test_flow_first_seen_from_server_side:PASS
tests/lab-test.c:1755:test_flow_distinct_keys:PASS
tests/lab-test.c:1756:test_flow_table_grows_and_keeps_order:PASS
tests/lab-test.c:1757:test_flow_table_limit:PASS
tests/lab-test.c:1758:test_flow_table_print:PASS
tests/lab-test.c:1759:test_report_malformed_capture_matches_expected:PASS
tests/lab-test.c:1760:test_report_small_capture:PASS
tests/lab-test.c:1761:test_report_summary_only:PASS
tests/lab-test.c:1762:test_report_truncated_capture:PASS
tests/lab-test.c:1763:test_report_bad_file_header:PASS
tests/lab-test.c:1764:test_report_empty_capture:PASS
tests/lab-test.c:1765:test_report_flow_cannot_be_stored:PASS
tests/lab-test.c:1766:test_report_write_errors:PASS

-----------------------
88 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ======================================================================
 * Layer 1: the pcap reader.
 *
 * Works on a capture that is already in memory. It never touches a file,
 * never allocates, and never reads a byte before checking it is there.
 * Every multi-byte value is built a byte at a time with shifts, in the
 * byte order the file was written in.
 * ====================================================================== */

/** Byte order of a multi-byte field. */
typedef enum
{
  ORDER_LE, /**< little endian: least significant byte first */
  ORDER_BE  /**< big endian (network order): most significant byte first */
} byte_order;

/*
 * get_u16() and get_u32() are the one exception to "every function that
 * parses bytes takes a length". They read a fixed width (2 or 4 bytes) at p
 * and never look further, and every caller has already checked those bytes
 * are inside its buffer before calling. A length argument would only repeat
 * a check the caller has just made.
 */

/**
 * @brief Read a 16-bit value from exactly 2 bytes.
 * @param p pointer to 2 bytes; the caller has checked they exist
 * @param o the byte order to read them in
 */
uint16_t get_u16(const uint8_t *p, byte_order o);

/**
 * @brief Read a 32-bit value from exactly 4 bytes.
 * @param p pointer to 4 bytes; the caller has checked they exist
 * @param o the byte order to read them in
 */
uint32_t get_u32(const uint8_t *p, byte_order o);

/** Result of opening a capture or reading a record. */
typedef enum
{
  PCAP_OK,                  /**< success */
  PCAP_END,                 /**< no more records: the whole file was read */
  PCAP_ERR_SHORT_FILE_HDR,  /**< file shorter than the 24 byte header */
  PCAP_ERR_PCAPNG,          /**< file starts with the pcapng magic 0a 0d 0d 0a */
  PCAP_ERR_BAD_MAGIC,       /**< magic is 0xa1b2c3d4 in neither byte order */
  PCAP_ERR_BAD_VERSION,     /**< major version is not 2 */
  PCAP_ERR_BAD_LINKTYPE,    /**< link type is not 1 (Ethernet) */
  PCAP_ERR_SHORT_REC_HDR,   /**< a 16 byte record header runs past the end */
  PCAP_ERR_SHORT_REC_DATA,  /**< a record's captured bytes run past the end */
  PCAP_ERR_CAPLEN_GT_ORIG   /**< a record captured more than was on the wire */
} pcap_status;

/** Size of the pcap file header in bytes. */
#define PCAP_FILE_HDR_LEN 24
/** Size of a pcap record header in bytes. */
#define PCAP_REC_HDR_LEN 16

/** State of a capture being read. Fill it with pcap_open(). */
typedef struct
{
  const uint8_t *buf;  /**< the whole capture, not owned */
  size_t len;          /**< bytes in buf */
  size_t off;          /**< offset of the next record header; always <= len */
  byte_order order;    /**< byte order of the pcap headers */
  uint16_t ver_major;  /**< major version (2) */
  uint16_t ver_minor;  /**< minor version (not checked) */
  uint32_t snaplen;    /**< most bytes kept of any one frame */
  uint32_t linktype;   /**< link type (1) */
  uint64_t frame;      /**< number (from 1) of the last record read or attempted;
                            after a record error it names the bad frame,
                            0 means the error was in the file header */
} pcap_reader;

/** One record. data points into the reader's buffer. */
typedef struct
{
  uint32_t ts_sec;      /**< timestamp, seconds since the epoch */
  uint32_t ts_usec;     /**< timestamp, microseconds */
  uint32_t caplen;      /**< bytes of the frame present at data */
  uint32_t origlen;     /**< length of the frame on the wire */
  const uint8_t *data;  /**< caplen bytes, inside the reader's buffer */
} pcap_record;

/**
 * @brief Check the file header of an in-memory capture and prepare to read it.
 *
 * Checks, in order: pcapng magic (at least 4 bytes), at least 24 bytes,
 * magic number, major version, link type.
 *
 * @param r reader to fill in (not NULL)
 * @param buf the capture; may be NULL only when len is 0
 * @param len bytes in buf
 * @return PCAP_OK or one of the file header errors
 */
pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len);

/**
 * @brief Hand out the next record.
 *
 * Checks, in order: the record header fits, the captured bytes fit,
 * caplen <= origlen. On an error the reader does not advance and
 * r->frame names the bad record.
 *
 * @param r reader opened with pcap_open()
 * @param rec filled in on PCAP_OK
 * @return PCAP_OK, PCAP_END when the file is used up, or a record error
 */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/**
 * @brief Describe a status in words, without the frame number.
 * @return a static string; never NULL
 */
const char *pcap_strerror(pcap_status s);

/** Size of the buffer pcap_error_message() writes, terminator included. */
#define PCAP_MSG_LEN 128

/**
 * @brief Write the full error message for main to print, e.g.
 * "record data runs past the end of the file at frame 13".
 *
 * The location is " at frame N", from r->frame, or a "file header: " prefix
 * when r->frame is 0 (no record has been reached). Cannot fail: the longest
 * reason plus either location fits in PCAP_MSG_LEN.
 *
 * @param r the reader that returned s
 * @param s the status
 * @param out a buffer of PCAP_MSG_LEN bytes
 * @return out
 */
const char *pcap_error_message(const pcap_reader *r, pcap_status s, char out[static PCAP_MSG_LEN]);

/* ======================================================================
 * Layer 2: the header parsers.
 *
 * Each parser takes a pointer and a length, never looks past the length,
 * and fills in a struct or reports why the header does not fit or is not
 * legal. Frame fields are big endian (network order), read with shifts.
 * No I/O and no allocation in this layer.
 * ====================================================================== */

/** Why a header was rejected. */
typedef enum
{
  HDR_OK,                     /**< header parsed */
  HDR_SHORT,                  /**< fewer bytes than the fixed header needs */
  HDR_ARP_NOT_ETH_IPV4,       /**< ARP is not IPv4 over Ethernet */
  HDR_IP_BAD_VERSION,         /**< IPv4 version is not 4 */
  HDR_IP_BAD_IHL,             /**< IPv4 IHL under 5 */
  HDR_IP_IHL_PAST_CAPTURE,    /**< IPv4 header runs past the captured bytes */
  HDR_IP_TOTLEN_LT_HDR,       /**< IPv4 total length shorter than its header */
  HDR_IP_TOTLEN_PAST_CAPTURE, /**< IPv4 total length past the captured bytes, not snapped */
  HDR_TCP_BAD_DOFF,           /**< TCP data offset under 5 */
  HDR_TCP_DOFF_PAST_CAPTURE,  /**< TCP header runs past the captured bytes */
  HDR_UDP_BAD_LEN,            /**< UDP length under 8 */
  HDR_UDP_LEN_PAST_PAYLOAD    /**< UDP length longer than the IPv4 payload */
} hdr_status;

#define MAC_LEN 6
#define ETH_HDR_LEN 14
#define ARP_LEN 28
#define IPV4_MIN_HDR_LEN 20
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8

#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define IPPROTO_NUM_TCP 6u
#define IPPROTO_NUM_UDP 17u
#define ARP_OP_REQUEST 1u
#define ARP_OP_REPLY 2u

/** TCP flag bits, as in byte 13 of the TCP header. */
#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_URG 0x20u
#define TCP_ECE 0x40u
#define TCP_CWR 0x80u

/** An Ethernet II header. */
typedef struct
{
  uint8_t dst[MAC_LEN];
  uint8_t src[MAC_LEN];
  uint16_t type;          /**< EtherType */
  const uint8_t *payload; /**< the bytes after the 14 byte header */
  size_t payload_len;     /**< captured bytes after the header (padding included) */
} eth_hdr;

/** An ARP packet for IPv4 over Ethernet. */
typedef struct
{
  uint16_t htype, ptype;
  uint8_t hlen, plen;
  uint16_t op;
  uint8_t sha[MAC_LEN]; /**< sender MAC */
  uint32_t spa;   /**< sender IP */
  uint8_t tha[MAC_LEN]; /**< target MAC */
  uint32_t tpa;   /**< target IP */
} arp_hdr;

/** An IPv4 header plus where its payload is. */
typedef struct
{
  uint8_t version, ihl, tos, ttl, proto;
  uint16_t total_len, id, cksum;
  bool df, mf;            /**< don't fragment, more fragments */
  uint16_t frag_off;      /**< fragment offset in 8 byte units */
  uint32_t src, dst;
  const uint8_t *hdr;     /**< start of the header */
  size_t hdr_len;         /**< IHL * 4 */
  const uint8_t *payload; /**< transport header: hdr + IHL * 4, not hdr + 20 */
  size_t payload_len;     /**< payload bytes captured: min(total length, captured) - hdr_len */
  size_t payload_wire_len;/**< payload bytes on the wire: total length - hdr_len */
} ipv4_hdr;

/** A TCP header. */
typedef struct
{
  uint16_t sport, dport;
  uint32_t seq, ack; /**< raw 32-bit values */
  uint8_t doff;      /**< data offset in 32-bit words */
  uint8_t flags;     /**< TCP_FIN ... TCP_CWR */
  uint16_t win;      /**< raw window, unscaled */
  uint16_t cksum, urg;
  size_t hdr_len;    /**< doff * 4 */
} tcp_hdr;

/** A UDP header. */
typedef struct
{
  uint16_t sport, dport;
  uint16_t len;   /**< UDP length, header included */
  uint16_t cksum; /**< 0 means the sender did not compute one */
} udp_hdr;

/**
 * @brief Parse an Ethernet II header.
 * @return HDR_OK or HDR_SHORT (fewer than 14 bytes)
 */
hdr_status eth_parse(const uint8_t *p, size_t len, eth_hdr *out);

/**
 * @brief Parse an ARP packet (the Ethernet payload).
 * @return HDR_OK, HDR_SHORT (fewer than 28 bytes) or HDR_ARP_NOT_ETH_IPV4
 */
hdr_status arp_parse(const uint8_t *p, size_t len, arp_hdr *out);

/**
 * @brief Parse an IPv4 header (the Ethernet payload), with the checks of
 * spec step 3 in order: fewer than 20 bytes, version, IHL under 5, IHL past
 * the captured bytes, total length shorter than the header, total length
 * past the captured bytes (legal only when snapped).
 *
 * Does not verify the header checksum or look at fragments: see
 * ipv4_cksum_ok() and ipv4_is_fragment().
 *
 * @param p the IPv4 header
 * @param len captured bytes at p (Ethernet padding included)
 * @param snapped true when the frame was cut by the snaplen (caplen < origlen)
 */
hdr_status ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_hdr *out);

/** @brief Spec step 4: true if the header checksum of a parsed header verifies. */
bool ipv4_cksum_ok(const ipv4_hdr *ip);

/** @brief Spec step 5: true if more fragments is set or the fragment offset is not 0. */
bool ipv4_is_fragment(const ipv4_hdr *ip);

/**
 * @brief Parse a TCP header.
 * @param p the TCP header
 * @param len captured bytes of the segment (ipv4_hdr.payload_len)
 * @return HDR_OK, HDR_SHORT, HDR_TCP_BAD_DOFF or HDR_TCP_DOFF_PAST_CAPTURE
 */
hdr_status tcp_parse(const uint8_t *p, size_t len, tcp_hdr *out);

/**
 * @brief Parse a UDP header.
 * @param p the UDP header
 * @param len captured bytes of the datagram (ipv4_hdr.payload_len)
 * @param ip_payload_len IPv4 payload by the headers (ipv4_hdr.payload_wire_len),
 *        not the captured bytes
 * @return HDR_OK, HDR_SHORT, HDR_UDP_BAD_LEN or HDR_UDP_LEN_PAST_PAYLOAD
 */
hdr_status udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr *out);

/* ---------------- Internet checksum ---------------- */

/**
 * @brief Add bytes to a running ones' complement sum, 16 bits at a time.
 * An odd last byte is the high byte of a word padded with zero. Carries are
 * folded early so the uint32_t never wraps. Only the last call of a chain
 * may have an odd len.
 */
uint32_t csum_add(uint32_t acc, const uint8_t *p, size_t len);

/** @brief Fold the carries of a sum, in a loop until none are left. */
uint16_t csum_fold(uint32_t acc);

/** @brief The Internet checksum of len bytes. Over data that includes a correct checksum it is 0. */
uint16_t inet_checksum(const uint8_t *p, size_t len);

/** Result of checking a TCP or UDP checksum. */
typedef enum
{
  CK_OK,      /**< verified */
  CK_BAD,     /**< did not verify */
  CK_NONE,    /**< UDP checksum field is 0: the sender did not compute one */
  CK_PARTIAL  /**< the capture did not keep the whole segment */
} cksum_status;

/**
 * @brief Verify a TCP or UDP checksum over the pseudo header and seg_len
 * bytes of segment.
 * @param src source IP
 * @param dst destination IP
 * @param proto 6 or 17
 * @param seg the segment
 * @param captured segment bytes present at seg
 * @param seg_len segment length by the headers
 * @return CK_PARTIAL if captured < seg_len, else CK_OK or CK_BAD
 */
cksum_status transport_checksum(uint32_t src, uint32_t dst, uint8_t proto,
                                const uint8_t *seg, size_t captured, size_t seg_len);

/**
 * @brief Check a UDP checksum: CK_NONE if the checksum field is 0,
 * otherwise as transport_checksum() with proto 17.
 * @param seg the UDP header and data; the caller has parsed it with udp_parse()
 */
cksum_status udp_checksum(uint32_t src, uint32_t dst, const uint8_t *seg,
                          size_t captured, size_t seg_len);

/** @brief "ok", "bad", "none" or "partial". */
const char *cksum_str(cksum_status s);

/* ---------------- Formatting ---------------- */

/* The formatters cannot fail: each writes into a buffer whose size is the
 * named constant for the longest possible result, and builds the text
 * itself without snprintf. */

#define MAC_STR_LEN 18       /**< "xx:xx:xx:xx:xx:xx" and the terminator */
#define IPV4_STR_LEN 16      /**< "255.255.255.255" and the terminator */
#define TCP_FLAGS_STR_LEN 9  /**< "FSRPUEW." and the terminator */

/**
 * @brief Six lowercase hex pairs separated by colons.
 * @param mac MAC_LEN bytes
 * @param out a buffer of MAC_STR_LEN bytes
 * @return out
 */
const char *fmt_mac(const uint8_t mac[static MAC_LEN], char out[static MAC_STR_LEN]);

/**
 * @brief Dotted quad.
 * @param out a buffer of IPV4_STR_LEN bytes
 * @return out
 */
const char *fmt_ipv4(uint32_t addr, char out[static IPV4_STR_LEN]);

/**
 * @brief The letters F S R P U E W for each flag set, in that order, then
 * "." if ACK is set; "none" if no flag at all is set.
 * @param out a buffer of TCP_FLAGS_STR_LEN bytes
 * @return out
 */
const char *fmt_tcp_flags(uint8_t flags, char out[static TCP_FLAGS_STR_LEN]);

/* ======================================================================
 * Layer 3: decoding and reporting.
 *
 * Walks each frame down the stack with the layer 2 parsers, keeps the
 * flow table (the only allocation in the program besides main's file
 * buffer), and writes the report to a FILE *.
 * ====================================================================== */

/** Room for the longest frame description, terminator included. report.c
 * checks at compile time that the widest possible line (a TCP line, 124
 * characters) fits. */
#define DESC_MAX 160

/** What decode_frame() found in one frame. */
typedef struct
{
  char desc[DESC_MAX]; /**< the line after "<n> <time> ", without the newline */
  bool is_flow;        /**< true when desc is a TCP or UDP line */
  uint8_t proto;       /**< 6 or 17 when is_flow */
  uint32_t src, dst;   /**< addresses when is_flow */
  uint16_t sport, dport;
} frame_result;

/**
 * @brief Walk one frame down the stack and describe it in one line.
 *
 * Applies the "what counts as malformed" checks in the spec's order and
 * stops at the first problem.
 *
 * @param p the frame's captured bytes
 * @param caplen bytes at p
 * @param origlen the frame's length on the wire; caplen < origlen means
 *        the snaplen cut the frame
 * @param out filled in
 */
void decode_frame(const uint8_t *p, size_t caplen, uint32_t origlen, frame_result *out);

/**
 * @brief Microseconds from (sec0, usec0) to (sec, usec), borrowing from the
 * seconds when the microseconds go negative. May be negative.
 */
int64_t time_diff_usec(uint32_t sec, uint32_t usec, uint32_t sec0, uint32_t usec0);

/** Size of the buffer fmt_reltime() writes: "-9223372036854.775808" and the terminator. */
#define RELTIME_STR_LEN 22

/**
 * @brief Seconds with exactly six decimals, e.g. "0.021101" or "-1.000500".
 * Integer arithmetic only. Cannot fail: every int64_t fits in RELTIME_STR_LEN.
 * @param out a buffer of RELTIME_STR_LEN bytes
 * @return out
 */
const char *fmt_reltime(int64_t usec, char out[static RELTIME_STR_LEN]);

/** One TCP or UDP conversation, both directions. */
typedef struct
{
  uint8_t proto;
  uint32_t a_ip, b_ip;     /**< side A is the source of the first packet seen */
  uint16_t a_port, b_port;
  uint64_t packets;        /**< frames that got a TCP or UDP line */
  uint64_t bytes;          /**< sum of their original lengths */
} flow;

/** Flows in the order they were first seen. */
typedef struct
{
  flow *v;
  size_t n;   /**< flows in use */
  size_t cap; /**< flows allocated */
  size_t max; /**< most flows the table may hold; flow_table_init() sets the
                   largest count whose size in bytes fits in a size_t */
} flow_table;

/** @brief Make an empty table. */
void flow_table_init(flow_table *t);

/**
 * @brief Count a frame with a TCP or UDP line in its flow, adding the flow
 * if it is new.
 * @param fr a result with is_flow set
 * @param origlen the frame's original length
 * @return false if the table already holds max flows or memory ran out
 *         (the table is unchanged)
 */
bool flow_table_add(flow_table *t, const frame_result *fr, uint32_t origlen);

/** @brief Free the table's memory and make it empty again. */
void flow_table_free(flow_table *t);

/**
 * @brief Write one line per flow:
 * "TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=13 bytes=4403".
 * @return false if a write failed
 */
bool flow_table_print(const flow_table *t, FILE *out);

/** Exit statuses. */
#define EXIT_OK 0
#define EXIT_USAGE 1
#define EXIT_BAD_FILE 2

/**
 * @brief Run a whole in-memory capture and write the report.
 *
 * Writes one line per frame (unless summary_only), then a blank line
 * (unless summary_only) and the flow lines. If the capture is not well
 * formed, the frames before the problem stay written, a message naming
 * the problem and the frame goes to err, and there is no summary.
 *
 * @return EXIT_OK, or EXIT_BAD_FILE for a bad capture, running out of
 *         memory, or a failed write to out
 */
int run_report(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err);

/**
 * @brief run_report() with a flow table the caller owns.
 *
 * run_report() is this with a fresh table that it frees afterwards. Taking
 * the table lets a test give it a small max and so reach the path where a
 * flow cannot be stored, which otherwise needs realloc to fail.
 *
 * @param flows an initialised table; flows are added to it and it is not freed
 * @return as run_report(); when a flow cannot be stored, "out of memory" goes
 *         to err and the result is EXIT_BAD_FILE
 */
int run_report_flows(const uint8_t *buf, size_t len, bool summary_only, flow_table *flows,
                     FILE *out, FILE *err);

#endif // LAB_H

```

### main.c

```c

/*
 * Command line, reading the file into memory, and handing it to layer 3.
 */
/* getopt, optind and opterr are POSIX, not ISO C. Asking for POSIX.1-2008
 * declares them under any -std (gnu17, c11, c23), and on glibc it also selects
 * the POSIX getopt, which stops at the first operand instead of reordering
 * argv the GNU way. Must come before any #include. */
#define _POSIX_C_SOURCE 200809L

#include "lab.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static const char USAGE[] =
  "Usage: myapp [-s] <capture>\n"
  "\n"
  "  -s         print only the flow summary\n"
  "  <capture>  a pcap file of Ethernet frames\n";

/* Print "myapp: <message>" on stderr. If stderr itself fails there is
 * nowhere left to report it, so that result is deliberately ignored. */
__attribute__((format(printf, 1, 2)))
static void complain(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  (void)fputs("myapp: ", stderr);
  (void)vfprintf(stderr, fmt, ap);
  (void)fputc('\n', stderr);
  va_end(ap);
}

/* Read in chunks rather than trusting a file size from fseek/ftell, so a
 * pipe or a file that changes while being read is still handled. */
#define READ_CHUNK ((size_t)64 * 1024)

/* Double the buffer (starting at READ_CHUNK). On failure print why and leave
 * the buffer as it was. */
static bool grow(uint8_t **buf, size_t *cap, const char *path)
{
  size_t ncap = *cap == 0 ? READ_CHUNK : *cap * 2;
  if (ncap < *cap)
  {
    complain("%s is too large", path);
    return false;
  }
  uint8_t *nb = realloc(*buf, ncap);
  if (nb == NULL)
  {
    complain("out of memory reading %s", path);
    return false;
  }
  *buf = nb;
  *cap = ncap;
  return true;
}

/* Read the rest of f into *buf. On failure print why and return false. */
static bool read_all(FILE *f, const char *path, uint8_t **buf, size_t *len, size_t *cap)
{
  for (;;)
  {
    if (*len == *cap && !grow(buf, cap, path))
    {
      return false;
    }
    size_t n = fread(*buf + *len, 1, *cap - *len, f);
    *len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        complain("cannot read %s: %s", path, strerror(errno));
        return false;
      }
      return true; /* end of file */
    }
  }
}

/* Read all of path into a malloc'd buffer of exactly its size. On failure
 * print why and return false. */
static bool read_file(const char *path, uint8_t **out, size_t *outlen)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    complain("cannot open %s: %s", path, strerror(errno));
    return false;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  bool ok = read_all(f, path, &buf, &len, &cap);
  if (fclose(f) != 0 && ok)
  {
    complain("cannot close %s: %s", path, strerror(errno));
    ok = false;
  }
  if (!ok)
  {
    free(buf);
    return false;
  }
  /* Shrink to exactly the file's size, so a read past the end of the
   * capture is outside the allocation, where AddressSanitizer and valgrind
   * report it, instead of landing silently in unused capacity. If shrinking
   * fails the larger buffer is still valid. */
  if (len > 0 && len < cap)
  {
    uint8_t *nb = realloc(buf, len);
    if (nb != NULL)
    {
      buf = nb;
    }
  }
  *out = buf;
  *outlen = len;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc <= 1)
  {
    /* What `make leak` runs: a clean, successful path. */
    if (fputs(USAGE, stdout) == EOF || fflush(stdout) == EOF)
    {
      return EXIT_BAD_FILE;
    }
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  opterr = 0; /* we print the usage ourselves */
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      (void)fputs(USAGE, stderr);
      return EXIT_USAGE;
    }
  }
  if (argc - optind != 1)
  {
    (void)fputs(USAGE, stderr);
    return EXIT_USAGE;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  if (!read_file(argv[optind], &buf, &len))
  {
    return EXIT_BAD_FILE;
  }
  int rc = run_report(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}

```

### parse.c

```c

/*
 * Layer 2: header parsers, the Internet checksum, and formatting.
 * No I/O and no allocation. Every parser is bounded by its length argument.
 */
#include "lab.h"

#include <string.h>

/* Header layouts: byte offsets of each field, from RFC 894 (Ethernet II),
 * RFC 826 (ARP), RFC 791 (IPv4), RFC 793 (TCP) and RFC 768 (UDP). */
#define ETH_OFF_DST 0
#define ETH_OFF_SRC 6
#define ETH_OFF_TYPE 12

#define ARP_OFF_HTYPE 0
#define ARP_OFF_PTYPE 2
#define ARP_OFF_HLEN 4
#define ARP_OFF_PLEN 5
#define ARP_OFF_OP 6
#define ARP_OFF_SHA 8
#define ARP_OFF_SPA 14
#define ARP_OFF_THA 18
#define ARP_OFF_TPA 24
#define ARP_HTYPE_ETHERNET 1u
#define IPV4_ADDR_LEN 4u

#define IP_OFF_VER_IHL 0
#define IP_OFF_TOS 1
#define IP_OFF_TOTAL_LEN 2
#define IP_OFF_ID 4
#define IP_OFF_FLAGS_FRAG 6
#define IP_OFF_TTL 8
#define IP_OFF_PROTO 9
#define IP_OFF_CKSUM 10
#define IP_OFF_SRC 12
#define IP_OFF_DST 16
#define IP_VERSION_4 4u
#define IP_IHL_MIN 5u
#define IP_FLAG_DF 0x4000u
#define IP_FLAG_MF 0x2000u
#define IP_FRAG_OFF_MASK 0x1fffu

#define TCP_OFF_SPORT 0
#define TCP_OFF_DPORT 2
#define TCP_OFF_SEQ 4
#define TCP_OFF_ACK 8
#define TCP_OFF_DOFF 12
#define TCP_OFF_FLAGS 13
#define TCP_OFF_WIN 14
#define TCP_OFF_CKSUM 16
#define TCP_OFF_URG 18
#define TCP_DOFF_MIN 5u

#define UDP_OFF_SPORT 0
#define UDP_OFF_DPORT 2
#define UDP_OFF_LEN 4
#define UDP_OFF_CKSUM 6

/* IHL and the TCP data offset count 32-bit words. */
#define WORD_BYTES 4u

/* ---------------- Ethernet ---------------- */

hdr_status eth_parse(const uint8_t *p, size_t len, eth_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < ETH_HDR_LEN)
  {
    return HDR_SHORT;
  }
  memcpy(out->dst, p + ETH_OFF_DST, MAC_LEN);
  memcpy(out->src, p + ETH_OFF_SRC, MAC_LEN);
  out->type = get_u16(p + ETH_OFF_TYPE, ORDER_BE);
  out->payload = p + ETH_HDR_LEN;
  out->payload_len = len - ETH_HDR_LEN;
  return HDR_OK;
}

/* ---------------- ARP ---------------- */

hdr_status arp_parse(const uint8_t *p, size_t len, arp_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < ARP_LEN)
  {
    return HDR_SHORT;
  }
  out->htype = get_u16(p + ARP_OFF_HTYPE, ORDER_BE);
  out->ptype = get_u16(p + ARP_OFF_PTYPE, ORDER_BE);
  out->hlen = p[ARP_OFF_HLEN];
  out->plen = p[ARP_OFF_PLEN];
  /* The fixed offsets below are only right for IPv4 over Ethernet. */
  if (out->htype != ARP_HTYPE_ETHERNET || out->ptype != ETHERTYPE_IPV4 ||
      out->hlen != MAC_LEN || out->plen != IPV4_ADDR_LEN)
  {
    return HDR_ARP_NOT_ETH_IPV4;
  }
  out->op = get_u16(p + ARP_OFF_OP, ORDER_BE);
  memcpy(out->sha, p + ARP_OFF_SHA, MAC_LEN);
  out->spa = get_u32(p + ARP_OFF_SPA, ORDER_BE);
  memcpy(out->tha, p + ARP_OFF_THA, MAC_LEN);
  out->tpa = get_u32(p + ARP_OFF_TPA, ORDER_BE);
  return HDR_OK;
}

/* ---------------- IPv4 ---------------- */

/* Copy the fixed fields of a header whose length checks have passed. */
static void ipv4_read_fields(const uint8_t *p, ipv4_hdr *out)
{
  uint16_t ff = get_u16(p + IP_OFF_FLAGS_FRAG, ORDER_BE);
  out->tos = p[IP_OFF_TOS];
  out->id = get_u16(p + IP_OFF_ID, ORDER_BE);
  out->df = (ff & IP_FLAG_DF) != 0;
  out->mf = (ff & IP_FLAG_MF) != 0;
  out->frag_off = (uint16_t)(ff & IP_FRAG_OFF_MASK);
  out->ttl = p[IP_OFF_TTL];
  out->proto = p[IP_OFF_PROTO];
  out->cksum = get_u16(p + IP_OFF_CKSUM, ORDER_BE);
  out->src = get_u32(p + IP_OFF_SRC, ORDER_BE);
  out->dst = get_u32(p + IP_OFF_DST, ORDER_BE);
}

hdr_status ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < IPV4_MIN_HDR_LEN)
  {
    return HDR_SHORT;
  }
  out->version = (uint8_t)(p[IP_OFF_VER_IHL] >> 4);
  out->ihl = (uint8_t)(p[IP_OFF_VER_IHL] & 0x0fu);
  if (out->version != IP_VERSION_4)
  {
    return HDR_IP_BAD_VERSION;
  }
  if (out->ihl < IP_IHL_MIN)
  {
    return HDR_IP_BAD_IHL;
  }
  size_t hdr_len = (size_t)out->ihl * WORD_BYTES;
  /* Needed even though the total length checks below would usually catch
   * it: a snapped frame may legally have total length > len. */
  if (hdr_len > len)
  {
    return HDR_IP_IHL_PAST_CAPTURE;
  }
  out->total_len = get_u16(p + IP_OFF_TOTAL_LEN, ORDER_BE);
  if ((size_t)out->total_len < hdr_len)
  {
    return HDR_IP_TOTLEN_LT_HDR;
  }
  if ((size_t)out->total_len > len && !snapped)
  {
    return HDR_IP_TOTLEN_PAST_CAPTURE;
  }
  ipv4_read_fields(p, out);

  /* Bytes past the total length are Ethernet padding: ignore them. */
  size_t avail = (size_t)out->total_len < len ? (size_t)out->total_len : len;
  out->hdr = p;
  out->hdr_len = hdr_len;
  out->payload = p + hdr_len;
  out->payload_len = avail - hdr_len;
  out->payload_wire_len = (size_t)out->total_len - hdr_len;
  return HDR_OK;
}

bool ipv4_cksum_ok(const ipv4_hdr *ip)
{
  return inet_checksum(ip->hdr, ip->hdr_len) == 0;
}

bool ipv4_is_fragment(const ipv4_hdr *ip)
{
  return ip->mf || ip->frag_off != 0;
}

/* ---------------- TCP ---------------- */

hdr_status tcp_parse(const uint8_t *p, size_t len, tcp_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < TCP_MIN_HDR_LEN)
  {
    return HDR_SHORT;
  }
  out->doff = (uint8_t)(p[TCP_OFF_DOFF] >> 4);
  if (out->doff < TCP_DOFF_MIN)
  {
    return HDR_TCP_BAD_DOFF;
  }
  size_t hdr_len = (size_t)out->doff * WORD_BYTES;
  if (hdr_len > len)
  {
    return HDR_TCP_DOFF_PAST_CAPTURE;
  }
  out->sport = get_u16(p + TCP_OFF_SPORT, ORDER_BE);
  out->dport = get_u16(p + TCP_OFF_DPORT, ORDER_BE);
  out->seq = get_u32(p + TCP_OFF_SEQ, ORDER_BE);
  out->ack = get_u32(p + TCP_OFF_ACK, ORDER_BE);
  out->flags = p[TCP_OFF_FLAGS];
  out->win = get_u16(p + TCP_OFF_WIN, ORDER_BE);
  out->cksum = get_u16(p + TCP_OFF_CKSUM, ORDER_BE);
  out->urg = get_u16(p + TCP_OFF_URG, ORDER_BE);
  out->hdr_len = hdr_len;
  return HDR_OK;
}

/* ---------------- UDP ---------------- */

hdr_status udp_parse(const uint8_t *p, size_t len, size_t ip_payload_len, udp_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < UDP_HDR_LEN)
  {
    return HDR_SHORT;
  }
  out->len = get_u16(p + UDP_OFF_LEN, ORDER_BE);
  if (out->len < UDP_HDR_LEN)
  {
    return HDR_UDP_BAD_LEN;
  }
  /* Against the IPv4 payload by the headers: the capture may be snapped. */
  if ((size_t)out->len > ip_payload_len)
  {
    return HDR_UDP_LEN_PAST_PAYLOAD;
  }
  out->sport = get_u16(p + UDP_OFF_SPORT, ORDER_BE);
  out->dport = get_u16(p + UDP_OFF_DPORT, ORDER_BE);
  out->cksum = get_u16(p + UDP_OFF_CKSUM, ORDER_BE);
  return HDR_OK;
}

/* ---------------- Internet checksum ---------------- */

/* Fold once if the top bit is set, so adding another 16-bit word cannot wrap.
 * Folding does not change the ones' complement sum. */
#define CSUM_TOP_BIT 0x80000000u

static uint32_t csum_keep_small(uint32_t acc)
{
  if (acc & CSUM_TOP_BIT)
  {
    acc = (acc & 0xffffu) + (acc >> 16);
  }
  return acc;
}

uint32_t csum_add(uint32_t acc, const uint8_t *p, size_t len)
{
  size_t i = 0;
  while (len - i >= 2)
  {
    acc = csum_keep_small(acc) + get_u16(p + i, ORDER_BE);
    i += 2;
  }
  if (i < len)
  {
    acc = csum_keep_small(acc) + ((uint32_t)p[i] << 8);
  }
  return acc;
}

uint16_t csum_fold(uint32_t acc)
{
  while (acc >> 16)
  {
    acc = (acc & 0xffffu) + (acc >> 16);
  }
  return (uint16_t)acc;
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  return (uint16_t)~csum_fold(csum_add(0, p, len));
}

/* Ones' complement sum of the pseudo header, added as its six 16-bit words:
 * source (two words), destination (two words), zero and protocol, length.
 * An IPv4 segment length always fits in 16 bits (the total length does). */
static uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, size_t seg_len)
{
  return (src >> 16) + (src & 0xffffu) + (dst >> 16) + (dst & 0xffffu) + proto +
         (uint32_t)(seg_len & 0xffffu);
}

cksum_status transport_checksum(uint32_t src, uint32_t dst, uint8_t proto,
                                const uint8_t *seg, size_t captured, size_t seg_len)
{
  if (captured < seg_len)
  {
    return CK_PARTIAL;
  }
  uint32_t acc = pseudo_header_sum(src, dst, proto, seg_len);
  acc = csum_add(acc, seg, seg_len);
  return (uint16_t)~csum_fold(acc) == 0 ? CK_OK : CK_BAD;
}

cksum_status udp_checksum(uint32_t src, uint32_t dst, const uint8_t *seg,
                          size_t captured, size_t seg_len)
{
  /* udp_parse() has already checked the 8 byte header is there. */
  if (get_u16(seg + UDP_OFF_CKSUM, ORDER_BE) == 0)
  {
    return CK_NONE;
  }
  return transport_checksum(src, dst, (uint8_t)IPPROTO_NUM_UDP, seg, captured, seg_len);
}

const char *cksum_str(cksum_status s)
{
  switch (s)
  {
  case CK_OK:
    return "ok";
  case CK_BAD:
    return "bad";
  case CK_NONE:
    return "none";
  case CK_PARTIAL:
    return "partial";
  }
  return "unknown";
}

/* ---------------- Formatting ---------------- */

/* Write v (0-255) in decimal at out, without leading zeros. Returns the digits written (1-3). */
static size_t put_dec_u8(uint8_t v, char *out)
{
  size_t k = 0;
  if (v >= 100u)
  {
    out[k++] = (char)('0' + v / 100u);
  }
  if (v >= 10u)
  {
    out[k++] = (char)('0' + (v / 10u) % 10u);
  }
  out[k++] = (char)('0' + v % 10u);
  return k;
}

const char *fmt_mac(const uint8_t mac[static MAC_LEN], char out[static MAC_STR_LEN])
{
  static const char hex[] = "0123456789abcdef";
  size_t k = 0;
  for (size_t i = 0; i < MAC_LEN; i++)
  {
    if (i > 0)
    {
      out[k++] = ':';
    }
    out[k++] = hex[mac[i] >> 4];
    out[k++] = hex[mac[i] & 0x0fu];
  }
  out[k] = '\0'; /* k == 17 == MAC_STR_LEN - 1 */
  return out;
}

const char *fmt_ipv4(uint32_t addr, char out[static IPV4_STR_LEN])
{
  size_t k = 0;
  for (int shift = 24; shift >= 0; shift -= 8)
  {
    if (shift != 24)
    {
      out[k++] = '.';
    }
    k += put_dec_u8((uint8_t)(addr >> shift), out + k);
  }
  out[k] = '\0'; /* k <= 4 * 3 + 3 == IPV4_STR_LEN - 1 */
  return out;
}

const char *fmt_tcp_flags(uint8_t flags, char out[static TCP_FLAGS_STR_LEN])
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {
    {TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
    {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'},
  };

  if (flags == 0)
  {
    memcpy(out, "none", sizeof "none"); /* 5 <= TCP_FLAGS_STR_LEN */
    return out;
  }
  size_t k = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      out[k++] = order[i].letter;
    }
  }
  if (flags & TCP_ACK)
  {
    out[k++] = '.';
  }
  out[k] = '\0'; /* k <= 7 letters + '.' == TCP_FLAGS_STR_LEN - 1 */
  return out;
}

```

### pcap.c

```c

/*
 * Layer 1: the pcap reader. In-memory only, no I/O, no allocation.
 */
#include "lab.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_SUPPORTED_MAJOR 2u
#define LINKTYPE_ETHERNET 1u

/* File header layout: byte offsets of the fields the reader uses. */
#define FH_OFF_MAGIC 0
#define FH_OFF_VER_MAJOR 4
#define FH_OFF_VER_MINOR 6
#define FH_OFF_SNAPLEN 16
#define FH_OFF_LINKTYPE 20

/* Record header layout. */
#define RH_OFF_TS_SEC 0
#define RH_OFF_TS_USEC 4
#define RH_OFF_CAPLEN 8
#define RH_OFF_ORIGLEN 12

uint16_t get_u16(const uint8_t *p, byte_order o)
{
  uint16_t b0 = p[0];
  uint16_t b1 = p[1];
  if (o == ORDER_LE)
  {
    return (uint16_t)(b0 | (uint16_t)(b1 << 8));
  }
  return (uint16_t)((uint16_t)(b0 << 8) | b1);
}

uint32_t get_u32(const uint8_t *p, byte_order o)
{
  /* Widen to uint32_t before shifting: (int)0xff << 24 would overflow. */
  uint32_t b0 = p[0];
  uint32_t b1 = p[1];
  uint32_t b2 = p[2];
  uint32_t b3 = p[3];
  if (o == ORDER_LE)
  {
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
  }
  return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
}

pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len)
{
  static const uint8_t pcapng_magic[4] = {0x0a, 0x0d, 0x0d, 0x0a};

  memset(r, 0, sizeof *r);
  r->buf = buf;
  r->len = len;

  /* Checked before the length, so even a short pcapng file is named. */
  if (len >= sizeof pcapng_magic && memcmp(buf, pcapng_magic, sizeof pcapng_magic) == 0)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    return PCAP_ERR_SHORT_FILE_HDR;
  }

  if (get_u32(buf + FH_OFF_MAGIC, ORDER_LE) == PCAP_MAGIC)
  {
    r->order = ORDER_LE;
  }
  else if (get_u32(buf + FH_OFF_MAGIC, ORDER_BE) == PCAP_MAGIC)
  {
    r->order = ORDER_BE;
  }
  else
  {
    return PCAP_ERR_BAD_MAGIC;
  }

  r->ver_major = get_u16(buf + FH_OFF_VER_MAJOR, r->order);
  r->ver_minor = get_u16(buf + FH_OFF_VER_MINOR, r->order);
  r->snaplen = get_u32(buf + FH_OFF_SNAPLEN, r->order);
  r->linktype = get_u32(buf + FH_OFF_LINKTYPE, r->order);

  if (r->ver_major != PCAP_SUPPORTED_MAJOR)
  {
    return PCAP_ERR_BAD_VERSION;
  }
  if (r->linktype != LINKTYPE_ETHERNET)
  {
    return PCAP_ERR_BAD_LINKTYPE;
  }

  r->off = PCAP_FILE_HDR_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  /* Invariant: r->off <= r->len, so this cannot wrap. */
  size_t remaining = r->len - r->off;
  if (remaining == 0)
  {
    return PCAP_END;
  }

  r->frame++;

  if ((size_t)PCAP_REC_HDR_LEN > remaining)
  {
    return PCAP_ERR_SHORT_REC_HDR;
  }

  const uint8_t *h = r->buf + r->off;
  uint32_t ts_sec = get_u32(h + RH_OFF_TS_SEC, r->order);
  uint32_t ts_usec = get_u32(h + RH_OFF_TS_USEC, r->order);
  uint32_t caplen = get_u32(h + RH_OFF_CAPLEN, r->order);
  uint32_t origlen = get_u32(h + RH_OFF_ORIGLEN, r->order);
  remaining -= PCAP_REC_HDR_LEN;

  if ((size_t)caplen > remaining)
  {
    return PCAP_ERR_SHORT_REC_DATA;
  }
  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN_GT_ORIG;
  }

  rec->ts_sec = ts_sec;
  rec->ts_usec = ts_usec;
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_REC_HDR_LEN;

  /* Cannot pass r->len: both parts were checked against remaining. */
  r->off += PCAP_REC_HDR_LEN + (size_t)caplen;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s)
  {
  case PCAP_OK:
    return "ok";
  case PCAP_END:
    return "end of file";
  case PCAP_ERR_SHORT_FILE_HDR:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "file is pcapng, not pcap (save it as Wireshark/tcpdump - pcap)";
  case PCAP_ERR_BAD_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_BAD_VERSION:
    return "unsupported pcap version (major version is not 2)";
  case PCAP_ERR_BAD_LINKTYPE:
    return "link type is not Ethernet (1)";
  case PCAP_ERR_SHORT_REC_HDR:
    return "record header runs past the end of the file";
  case PCAP_ERR_SHORT_REC_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN_GT_ORIG:
    return "captured length is greater than original length";
  }
  return "unknown error";
}

const char *pcap_error_message(const pcap_reader *r, pcap_status s, char out[static PCAP_MSG_LEN])
{
  int n;
  if (r->frame == 0)
  {
    n = snprintf(out, PCAP_MSG_LEN, "file header: %s", pcap_strerror(s));
  }
  else
  {
    n = snprintf(out, PCAP_MSG_LEN, "%s at frame %" PRIu64, pcap_strerror(s), r->frame);
  }
  if (n < 0) // GCOVR_EXCL_START
  {
    out[0] = '\0'; // snprintf failed
  } // GCOVR_EXCL_STOP
  return out;
}

```

### report.c

```c

/*
 * Layer 3: decoding and reporting.
 */
#include "lab.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Frame decoding ---------------- */

/* The widest line decode_frame() can produce is a TCP line with every field
 * at its widest: both addresses 15 characters, ports 5 digits, all 8 flag
 * characters, seq and ack 10 digits, win 5 digits, len 5 digits (it is at
 * most the 16-bit IPv4 total length), and the 7 letter "partial". Every other
 * line is shorter. Checking this at compile time is what lets set_desc()
 * ignore truncation. */
#define LIT(s) (sizeof(s) - 1)
#define U16_DIGITS 5u
#define U32_DIGITS 10u
#define ENDPOINT_MAX ((IPV4_STR_LEN - 1u) + LIT(":") + U16_DIGITS)
#define TCP_LINE_MAX                                                                    \
  (LIT("TCP ") + ENDPOINT_MAX + LIT(" > ") + ENDPOINT_MAX + LIT(" [") +                 \
   (TCP_FLAGS_STR_LEN - 1u) + LIT("] seq=") + U32_DIGITS + LIT(" ack=") + U32_DIGITS + \
   LIT(" win=") + U16_DIGITS + LIT(" len=") + U16_DIGITS + LIT(" cksum=") + LIT("partial"))
_Static_assert(TCP_LINE_MAX + 1u <= DESC_MAX, "DESC_MAX is too small for the widest TCP line");

/* Format the description. The compile-time check above rules out truncation. */
__attribute__((format(printf, 2, 3)))
static void set_desc(frame_result *out, const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(out->desc, sizeof out->desc, fmt, ap);
  va_end(ap);
  if (n < 0) // GCOVR_EXCL_START
  {
    out->desc[0] = '\0'; // vsnprintf failed
  } // GCOVR_EXCL_STOP
}

static void decode_arp(const eth_hdr *e, frame_result *out)
{
  arp_hdr a;
  char spa[IPV4_STR_LEN], tpa[IPV4_STR_LEN], sha[MAC_STR_LEN];

  if (arp_parse(e->payload, e->payload_len, &a) != HDR_OK)
  {
    set_desc(out, "malformed ARP");
  }
  else if (a.op == ARP_OP_REQUEST)
  {
    set_desc(out, "ARP request who-has %s tell %s", fmt_ipv4(a.tpa, tpa), fmt_ipv4(a.spa, spa));
  }
  else if (a.op == ARP_OP_REPLY)
  {
    set_desc(out, "ARP reply %s is-at %s", fmt_ipv4(a.spa, spa), fmt_mac(a.sha, sha));
  }
  else
  {
    set_desc(out, "ARP op=%u", (unsigned)a.op);
  }
}

static void decode_tcp(const ipv4_hdr *ip, const char *src, const char *dst, frame_result *out)
{
  tcp_hdr t;
  char flags[TCP_FLAGS_STR_LEN];

  if (tcp_parse(ip->payload, ip->payload_len, &t) != HDR_OK)
  {
    set_desc(out, "malformed TCP");
    return;
  }

  /* By the headers, never the frame. tcp_parse() guarantees
   * hdr_len <= payload_len <= payload_wire_len, so this cannot wrap. */
  size_t len = ip->payload_wire_len - t.hdr_len;
  cksum_status ck = transport_checksum(ip->src, ip->dst, (uint8_t)IPPROTO_NUM_TCP, ip->payload,
                                       ip->payload_len, ip->payload_wire_len);

  out->is_flow = true;
  out->proto = (uint8_t)IPPROTO_NUM_TCP;
  out->sport = t.sport;
  out->dport = t.dport;
  set_desc(out, "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s",
           src, (unsigned)t.sport, dst, (unsigned)t.dport, fmt_tcp_flags(t.flags, flags), t.seq,
           t.ack, (unsigned)t.win, len, cksum_str(ck));
}

static void decode_udp(const ipv4_hdr *ip, const char *src, const char *dst, frame_result *out)
{
  udp_hdr u;

  if (udp_parse(ip->payload, ip->payload_len, ip->payload_wire_len, &u) != HDR_OK)
  {
    set_desc(out, "malformed UDP");
    return;
  }
  /* The checksum covers the UDP length (RFC 768). udp_parse() has checked
   * it is no longer than the IPv4 payload. */
  cksum_status ck = udp_checksum(ip->src, ip->dst, ip->payload, ip->payload_len, u.len);

  out->is_flow = true;
  out->proto = (uint8_t)IPPROTO_NUM_UDP;
  out->sport = u.sport;
  out->dport = u.dport;
  set_desc(out, "UDP %s:%u > %s:%u len=%u cksum=%s", src, (unsigned)u.sport, dst,
           (unsigned)u.dport, (unsigned)(u.len - UDP_HDR_LEN), cksum_str(ck));
}

static void decode_ipv4(const eth_hdr *e, bool snapped, frame_result *out)
{
  ipv4_hdr ip;
  char src[IPV4_STR_LEN], dst[IPV4_STR_LEN];

  /* Step 3 */
  if (ipv4_parse(e->payload, e->payload_len, snapped, &ip) != HDR_OK)
  {
    set_desc(out, "malformed IPv4");
    return;
  }
  fmt_ipv4(ip.src, src);
  fmt_ipv4(ip.dst, dst);

  if (!ipv4_cksum_ok(&ip)) /* step 4 */
  {
    set_desc(out, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst, (unsigned)ip.proto);
  }
  else if (ipv4_is_fragment(&ip)) /* step 5 */
  {
    set_desc(out, "IPv4 %s > %s proto=%u fragment", src, dst, (unsigned)ip.proto);
  }
  else if (ip.proto == IPPROTO_NUM_TCP) /* step 6, then step 7 */
  {
    out->src = ip.src;
    out->dst = ip.dst;
    decode_tcp(&ip, src, dst, out);
  }
  else if (ip.proto == IPPROTO_NUM_UDP) /* step 6, then step 8 */
  {
    out->src = ip.src;
    out->dst = ip.dst;
    decode_udp(&ip, src, dst, out);
  }
  else
  {
    set_desc(out, "IPv4 %s > %s proto=%u", src, dst, (unsigned)ip.proto);
  }
}

void decode_frame(const uint8_t *p, size_t caplen, uint32_t origlen, frame_result *out)
{
  eth_hdr e;

  memset(out, 0, sizeof *out);
  if (eth_parse(p, caplen, &e) != HDR_OK) /* step 1 */
  {
    set_desc(out, "malformed Ethernet");
  }
  else if (e.type == ETHERTYPE_ARP)
  {
    decode_arp(&e, out); /* step 2 */
  }
  else if (e.type == ETHERTYPE_IPV4)
  {
    decode_ipv4(&e, caplen < (size_t)origlen, out);
  }
  else
  {
    set_desc(out, "Ethernet type=0x%04x", (unsigned)e.type);
  }
}

/* ---------------- Time ---------------- */

#define USEC_PER_SEC 1000000

int64_t time_diff_usec(uint32_t sec, uint32_t usec, uint32_t sec0, uint32_t usec0)
{
  /* Both parts fit easily in int64_t: |seconds| < 2^32, times 10^6 < 2^52.
   * A negative microsecond part borrows from the seconds by plain addition. */
  int64_t dsec = (int64_t)sec - (int64_t)sec0;
  int64_t dusec = (int64_t)usec - (int64_t)usec0;
  return dsec * USEC_PER_SEC + dusec;
}

const char *fmt_reltime(int64_t usec, char out[static RELTIME_STR_LEN])
{
  /* Magnitude without negating INT64_MIN. At most 19 digits, so with the
   * sign and the point it is at most 21 characters: it always fits. */
  uint64_t mag = usec < 0 ? (uint64_t)(-(usec + 1)) + 1u : (uint64_t)usec;
  int n = snprintf(out, RELTIME_STR_LEN, "%s%" PRIu64 ".%06" PRIu64, usec < 0 ? "-" : "",
                   mag / (uint64_t)USEC_PER_SEC, mag % (uint64_t)USEC_PER_SEC);
  if (n < 0) // GCOVR_EXCL_START
  {
    out[0] = '\0'; // snprintf failed
  } // GCOVR_EXCL_STOP
  return out;
}

/* ---------------- Flow table ---------------- */

#define FLOW_TABLE_FIRST_CAP 8u

/* Every frame that adds a flow takes at least this many bytes of the capture
 * (record header, Ethernet, IPv4, UDP). A flow is smaller, so a capture that
 * fits in memory can never fill a table whose max is SIZE_MAX / sizeof(flow). */
#define SMALLEST_FLOW_FRAME (PCAP_REC_HDR_LEN + ETH_HDR_LEN + IPV4_MIN_HDR_LEN + UDP_HDR_LEN)
_Static_assert(sizeof(flow) < SMALLEST_FLOW_FRAME, "a flow must be smaller than its smallest frame");

/* One endpoint as a single number (address above the 16-bit port), so
 * matching a direction is two comparisons instead of four. */
static uint64_t endpoint(uint32_t ip, uint16_t port)
{
  return ((uint64_t)ip << 16) | port;
}

void flow_table_init(flow_table *t)
{
  t->v = NULL;
  t->n = 0;
  t->cap = 0;
  t->max = SIZE_MAX / sizeof *t->v;
}

/* The flow fr belongs to, in either direction, or NULL if it is new. */
static flow *flow_find(const flow_table *t, const frame_result *fr)
{
  uint64_t s = endpoint(fr->src, fr->sport);
  uint64_t d = endpoint(fr->dst, fr->dport);

  for (size_t i = 0; i < t->n; i++)
  {
    flow *f = &t->v[i];
    uint64_t a = endpoint(f->a_ip, f->a_port);
    uint64_t b = endpoint(f->b_ip, f->b_port);
    if (f->proto == fr->proto && ((a == s && b == d) || (a == d && b == s)))
    {
      return f;
    }
  }
  return NULL;
}

/* Make room for one more flow. False if the table is at max or realloc fails. */
static bool flow_table_grow(flow_table *t)
{
  if (t->cap >= t->max)
  {
    return false; /* full */
  }
  /* cap < max <= SIZE_MAX / sizeof(flow), so neither the doubling nor
   * the multiplication below can overflow. */
  size_t ncap = t->cap == 0 ? FLOW_TABLE_FIRST_CAP : t->cap * 2u;
  if (ncap > t->max)
  {
    ncap = t->max;
  }
  flow *nv = realloc(t->v, ncap * sizeof *t->v);
  if (nv == NULL) // GCOVR_EXCL_START: library call failure
  {
    return false;
  } // GCOVR_EXCL_STOP
  t->v = nv;
  t->cap = ncap;
  return true;
}

bool flow_table_add(flow_table *t, const frame_result *fr, uint32_t origlen)
{
  flow *f = flow_find(t, fr);
  if (f == NULL)
  {
    if (t->n == t->cap && !flow_table_grow(t))
    {
      return false;
    }
    /* Side A is the source of the first packet seen. */
    f = &t->v[t->n++];
    f->proto = fr->proto;
    f->a_ip = fr->src;
    f->a_port = fr->sport;
    f->b_ip = fr->dst;
    f->b_port = fr->dport;
    f->packets = 0;
    f->bytes = 0;
  }
  f->packets++;
  f->bytes += origlen;
  return true;
}

void flow_table_free(flow_table *t)
{
  free(t->v);
  flow_table_init(t);
}

bool flow_table_print(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->n; i++)
  {
    const flow *f = &t->v[i];
    char a[IPV4_STR_LEN], b[IPV4_STR_LEN];
    if (fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
                f->proto == IPPROTO_NUM_TCP ? "TCP" : "UDP", fmt_ipv4(f->a_ip, a),
                (unsigned)f->a_port, fmt_ipv4(f->b_ip, b), (unsigned)f->b_port, f->packets,
                f->bytes) < 0)
    {
      return false;
    }
  }
  return true;
}

/* ---------------- The whole capture ---------------- */

/* Messages to err: if err itself fails there is nothing left to report to. */
static void complain(FILE *err, const char *what)
{
  (void)fprintf(err, "myapp: %s\n", what);
}

/* Print one line per record (unless summary_only) and count the flows.
 * Stores the status that ended the walk (PCAP_END or a record error) in *end.
 * Returns false after reporting a write error or running out of memory. */
static bool report_records(pcap_reader *r, flow_table *flows, bool summary_only, FILE *out,
                           FILE *err, pcap_status *end)
{
  pcap_record rec;
  pcap_status s;
  uint32_t sec0 = 0, usec0 = 0;

  while ((s = pcap_next(r, &rec)) == PCAP_OK)
  {
    frame_result fr;
    char when[RELTIME_STR_LEN];

    if (r->frame == 1)
    {
      sec0 = rec.ts_sec;
      usec0 = rec.ts_usec;
    }
    decode_frame(rec.data, rec.caplen, rec.origlen, &fr);

    if (!summary_only &&
        fprintf(out, "%" PRIu64 " %s %s\n", r->frame,
                fmt_reltime(time_diff_usec(rec.ts_sec, rec.ts_usec, sec0, usec0), when),
                fr.desc) < 0)
    {
      complain(err, "error writing output");
      return false;
    }
    if (fr.is_flow)
    {
      /* With the default max this fails only when realloc does: each flow
       * needs a frame of at least SMALLEST_FLOW_FRAME bytes, so the max of
       * SIZE_MAX / sizeof(flow) flows cannot be reached first. */
      if (!flow_table_add(flows, &fr, rec.origlen))
      {
        complain(err, "out of memory");
        return false;
      }
    }
  }
  *end = s;
  return true;
}

/* The blank line (unless summary_only), the flow lines, and the final flush,
 * which is where a buffered write error finally shows up. */
static bool write_summary(const flow_table *flows, bool summary_only, FILE *out)
{
  return (summary_only || fputc('\n', out) != EOF) && flow_table_print(flows, out) &&
         fflush(out) != EOF;
}

int run_report_flows(const uint8_t *buf, size_t len, bool summary_only, flow_table *flows,
                     FILE *out, FILE *err)
{
  pcap_reader r;
  int rc = EXIT_OK;

  pcap_status s = pcap_open(&r, buf, len);
  if (s == PCAP_OK && !report_records(&r, flows, summary_only, out, err, &s))
  {
    rc = EXIT_BAD_FILE; /* already reported */
  }
  else if (s != PCAP_END)
  {
    char msg[PCAP_MSG_LEN];
    complain(err, pcap_error_message(&r, s, msg));
    rc = EXIT_BAD_FILE;
  }
  else if (!write_summary(flows, summary_only, out))
  {
    complain(err, "error writing output");
    rc = EXIT_BAD_FILE;
  }
  return rc;
}

int run_report(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err)
{
  flow_table flows;
  flow_table_init(&flows);
  int rc = run_report_flows(buf, len, summary_only, &flows, out, err);
  flow_table_free(&flows);
  return rc;
}

```

## Tests Files
### lab-test.c

```c

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"
#include "vectors.h"

void setUp(void) {}

void tearDown(void) {}

/* ======================================================================
 * Helpers: build pcap bytes in memory, in either byte order.
 * ====================================================================== */

static void put16(uint8_t *p, uint16_t v, byte_order o)
{
  if (o == ORDER_LE) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)(v >> 8);
  } else {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
  }
}

static void put32(uint8_t *p, uint32_t v, byte_order o)
{
  if (o == ORDER_LE) {
    put16(p, (uint16_t)(v & 0xffffu), o);
    put16(p + 2, (uint16_t)(v >> 16), o);
  } else {
    put16(p, (uint16_t)(v >> 16), o);
    put16(p + 2, (uint16_t)(v & 0xffffu), o);
  }
}

/* Write a 24 byte file header at buf. Returns 24. */
static size_t make_file_hdr(uint8_t *buf, byte_order o, uint16_t major,
                            uint32_t snaplen, uint32_t linktype)
{
  put32(buf, 0xa1b2c3d4u, o);
  put16(buf + 4, major, o);
  put16(buf + 6, 4, o);
  put32(buf + 8, 0, o);
  put32(buf + 12, 0, o);
  put32(buf + 16, snaplen, o);
  put32(buf + 20, linktype, o);
  return PCAP_FILE_HDR_LEN;
}

/* Append a record header and nbytes of data (value fill) at off. Returns the new offset. */
static size_t add_record(uint8_t *buf, size_t off, byte_order o, uint32_t sec, uint32_t usec,
                         uint32_t caplen, uint32_t origlen, size_t nbytes, uint8_t fill)
{
  put32(buf + off, sec, o);
  put32(buf + off + 4, usec, o);
  put32(buf + off + 8, caplen, o);
  put32(buf + off + 12, origlen, o);
  memset(buf + off + PCAP_REC_HDR_LEN, fill, nbytes);
  return off + PCAP_REC_HDR_LEN + nbytes;
}

/* Literal headers, written out by hand so they do not depend on put16/put32. */
static const uint8_t LE_HDR[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, /* snaplen 262144, link 1 */
};
static const uint8_t BE_HDR[24] = {
  0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x02, 0x00, 0x04,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x01, /* snaplen 96, link 1 */
};

/* Formatters write into fixed-size buffers. These check that nothing is
 * written past the buffer: fill a larger array with GUARD bytes, format into
 * the first n, and check the rest is untouched. */
#define GUARD_BYTE 0x5a
#define GUARD_LEN 8

static void assert_guard(const char *buf, size_t n)
{
  for (size_t i = n; i < n + GUARD_LEN; i++) {
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(GUARD_BYTE, (uint8_t)buf[i], "wrote past the buffer");
  }
}

/* ======================================================================
 * Layer 1: byte helpers
 * ====================================================================== */

void test_get_u16_both_orders(void)
{
  const uint8_t b[2] = {0x12, 0x34};
  TEST_ASSERT_EQUAL_HEX16(0x3412, get_u16(b, ORDER_LE));
  TEST_ASSERT_EQUAL_HEX16(0x1234, get_u16(b, ORDER_BE));
  const uint8_t ff[2] = {0xff, 0xfe};
  TEST_ASSERT_EQUAL_HEX16(0xfeff, get_u16(ff, ORDER_LE));
  TEST_ASSERT_EQUAL_HEX16(0xfffe, get_u16(ff, ORDER_BE));
}

void test_get_u32_both_orders(void)
{
  const uint8_t b[4] = {0x12, 0x34, 0x56, 0x78};
  TEST_ASSERT_EQUAL_HEX32(0x78563412u, get_u32(b, ORDER_LE));
  TEST_ASSERT_EQUAL_HEX32(0x12345678u, get_u32(b, ORDER_BE));
  /* High bit set in the top byte: must not go through a signed int. */
  const uint8_t hi[4] = {0xff, 0x00, 0x00, 0x80};
  TEST_ASSERT_EQUAL_HEX32(0x800000ffu, get_u32(hi, ORDER_LE));
  TEST_ASSERT_EQUAL_HEX32(0xff000080u, get_u32(hi, ORDER_BE));
}

/* ======================================================================
 * Layer 1: pcap_open
 * ====================================================================== */

void test_open_valid_le_header(void)
{
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, LE_HDR, sizeof LE_HDR));
  TEST_ASSERT_EQUAL(ORDER_LE, r.order);
  TEST_ASSERT_EQUAL_UINT16(2, r.ver_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.ver_minor);
  TEST_ASSERT_EQUAL_UINT32(262144u, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1u, r.linktype);
  TEST_ASSERT_EQUAL_size_t(24, r.off);
  TEST_ASSERT_EQUAL_UINT64(0, r.frame);
}

void test_open_valid_be_header(void)
{
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, BE_HDR, sizeof BE_HDR));
  TEST_ASSERT_EQUAL(ORDER_BE, r.order);
  TEST_ASSERT_EQUAL_UINT16(2, r.ver_major);
  TEST_ASSERT_EQUAL_UINT16(4, r.ver_minor);
  TEST_ASSERT_EQUAL_UINT32(96u, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1u, r.linktype);
  TEST_ASSERT_EQUAL_size_t(24, r.off);
}

void test_open_minor_version_not_checked(void)
{
  uint8_t buf[24];
  memcpy(buf, LE_HDR, sizeof buf);
  buf[6] = 0x07; /* minor 7 */
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, sizeof buf));
  TEST_ASSERT_EQUAL_UINT16(7, r.ver_minor);
}

void test_open_header_cut_at_every_length(void)
{
  pcap_reader r;
  for (size_t n = 0; n < PCAP_FILE_HDR_LEN; n++) {
    TEST_ASSERT_EQUAL_MESSAGE(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, LE_HDR, n), "LE");
    TEST_ASSERT_EQUAL_MESSAGE(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, BE_HDR, n), "BE");
    TEST_ASSERT_EQUAL_UINT64(0, r.frame);
  }
}

void test_open_empty_null_buffer(void)
{
  pcap_reader r;
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, NULL, 0));
}

void test_open_bad_magic(void)
{
  uint8_t buf[24];
  pcap_reader r;

  memset(buf, 0, sizeof buf);
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_MAGIC, pcap_open(&r, buf, sizeof buf));

  /* Magic with its 16-bit halves swapped. */
  memcpy(buf, LE_HDR, sizeof buf);
  buf[0] = 0xb2; buf[1] = 0xa1; buf[2] = 0xd4; buf[3] = 0xc3;
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_MAGIC, pcap_open(&r, buf, sizeof buf));

  /* Nanosecond pcap (0xa1b23c4d) is not 0xa1b2c3d4, so it is not accepted. */
  buf[0] = 0x4d; buf[1] = 0x3c; buf[2] = 0xb2; buf[3] = 0xa1;
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_MAGIC, pcap_open(&r, buf, sizeof buf));
}

void test_open_pcapng_magic(void)
{
  uint8_t buf[28];
  pcap_reader r;
  memset(buf, 0, sizeof buf);
  buf[0] = 0x0a; buf[1] = 0x0d; buf[2] = 0x0d; buf[3] = 0x0a;
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, buf, sizeof buf));
  /* Named as pcapng even when shorter than a pcap header. */
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, buf, 4));
  /* Three bytes are not enough to tell. */
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, buf, 3));
  /* Only the first three magic bytes match: just not a pcap file. */
  buf[3] = 0x00;
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_MAGIC, pcap_open(&r, buf, 24));
}

void test_open_wrong_version(void)
{
  uint8_t buf[24];
  pcap_reader r;
  make_file_hdr(buf, ORDER_LE, 1, 65535, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_VERSION, pcap_open(&r, buf, sizeof buf));
  make_file_hdr(buf, ORDER_BE, 3, 65535, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_VERSION, pcap_open(&r, buf, sizeof buf));
  /* Version 2 written in the other byte order reads as 0x0200. */
  make_file_hdr(buf, ORDER_BE, 2, 65535, 1);
  buf[4] = 0x02; buf[5] = 0x00;
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_VERSION, pcap_open(&r, buf, sizeof buf));
  TEST_ASSERT_EQUAL_UINT16(0x0200, r.ver_major);
}

void test_open_wrong_linktype(void)
{
  uint8_t buf[24];
  pcap_reader r;
  make_file_hdr(buf, ORDER_LE, 2, 65535, 0);
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_LINKTYPE, pcap_open(&r, buf, sizeof buf));
  make_file_hdr(buf, ORDER_BE, 2, 65535, 101);
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_LINKTYPE, pcap_open(&r, buf, sizeof buf));
  TEST_ASSERT_EQUAL_UINT32(101u, r.linktype);
}

/* ======================================================================
 * Layer 1: pcap_next
 * ====================================================================== */

void test_next_zero_records(void)
{
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, LE_HDR, sizeof LE_HDR));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT64(0, r.frame);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, BE_HDR, sizeof BE_HDR));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  /* Asking again after the end is still the end. */
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

static void check_two_records(byte_order o)
{
  uint8_t buf[24 + 16 + 3 + 16 + 5];
  size_t off = make_file_hdr(buf, o, 2, 65535, 1);
  off = add_record(buf, off, o, 1791129600u, 999999u, 3, 3, 3, 0xaa);
  off = add_record(buf, off, o, 0x80000001u, 1u, 5, 60, 5, 0xbb);
  TEST_ASSERT_EQUAL_size_t(sizeof buf, off);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, sizeof buf));
  TEST_ASSERT_EQUAL(o, r.order);

  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT64(1, r.frame);
  TEST_ASSERT_EQUAL_UINT32(1791129600u, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(999999u, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(3, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(3, rec.origlen);
  TEST_ASSERT_EQUAL_PTR(buf + 40, rec.data);
  TEST_ASSERT_EQUAL_HEX8(0xaa, rec.data[2]);

  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT64(2, r.frame);
  TEST_ASSERT_EQUAL_UINT32(0x80000001u, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(1u, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(5, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(60, rec.origlen);
  TEST_ASSERT_EQUAL_PTR(buf + 59, rec.data);
  TEST_ASSERT_EQUAL_HEX8(0xbb, rec.data[4]);

  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT64(2, r.frame);
}

void test_next_two_records_le(void) { check_two_records(ORDER_LE); }
void test_next_two_records_be(void) { check_two_records(ORDER_BE); }

void test_next_snaplen_record_accepted(void)
{
  /* caplen < origlen: cut by the snaplen, not broken. */
  uint8_t buf[24 + 16 + 96];
  size_t off = make_file_hdr(buf, ORDER_BE, 2, 96, 1);
  off = add_record(buf, off, ORDER_BE, 1, 0, 96, 1514, 96, 0x11);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(96, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(1514, rec.origlen);
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

void test_next_zero_length_record(void)
{
  uint8_t buf[24 + 16];
  size_t off = make_file_hdr(buf, ORDER_LE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_LE, 1, 0, 0, 0, 0, 0);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(0, rec.caplen);
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

void test_next_record_header_cut(void)
{
  uint8_t buf[24 + 16 + 4 + 16];
  size_t off = make_file_hdr(buf, ORDER_LE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_LE, 1, 0, 4, 4, 4, 0x22);
  size_t first_end = off;
  off = add_record(buf, off, ORDER_LE, 2, 0, 0, 0, 0, 0);

  pcap_reader r;
  pcap_record rec;
  /* Cut inside the first record header: every length from 1 to 15. */
  for (size_t n = 1; n < PCAP_REC_HDR_LEN; n++) {
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, 24 + n));
    TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_REC_HDR, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT64(1, r.frame);
    TEST_ASSERT_EQUAL_size_t(24, r.off); /* did not advance */
  }
  /* Cut inside the second record header: frame 2 is the bad one. */
  for (size_t n = 1; n < PCAP_REC_HDR_LEN; n++) {
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, first_end + n));
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_REC_HDR, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT64(2, r.frame);
  }
}

void test_next_record_data_cut(void)
{
  uint8_t buf[24 + 16 + 10];
  size_t off = make_file_hdr(buf, ORDER_BE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_BE, 1, 0, 10, 10, 10, 0x33);
  pcap_reader r;
  pcap_record rec;
  /* Every cut from 0 to 9 data bytes present. */
  for (size_t n = 0; n < 10; n++) {
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, 24 + 16 + n));
    TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_REC_DATA, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT64(1, r.frame);
    TEST_ASSERT_EQUAL_size_t(24, r.off);
  }
  /* All 10 present is fine. */
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
}

void test_next_record_huge_caplen(void)
{
  /* caplen 0xffffffff must not wrap any offset arithmetic. */
  uint8_t buf[24 + 16 + 8];
  size_t off = make_file_hdr(buf, ORDER_LE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_LE, 1, 0, 0xffffffffu, 0xffffffffu, 8, 0);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_REC_DATA, pcap_next(&r, &rec));
}

void test_next_caplen_greater_than_origlen(void)
{
  uint8_t buf[24 + 16 + 60];
  size_t off = make_file_hdr(buf, ORDER_LE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_LE, 1, 0, 60, 59, 60, 0x44);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN_GT_ORIG, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT64(1, r.frame);
  TEST_ASSERT_EQUAL_size_t(24, r.off);
}

/* ======================================================================
 * Layer 1: error messages
 * ====================================================================== */

void test_strerror_every_status(void)
{
  const pcap_status all[] = {
    PCAP_OK, PCAP_END, PCAP_ERR_SHORT_FILE_HDR, PCAP_ERR_PCAPNG, PCAP_ERR_BAD_MAGIC,
    PCAP_ERR_BAD_VERSION, PCAP_ERR_BAD_LINKTYPE, PCAP_ERR_SHORT_REC_HDR,
    PCAP_ERR_SHORT_REC_DATA, PCAP_ERR_CAPLEN_GT_ORIG,
  };
  const size_t n = sizeof all / sizeof all[0];
  for (size_t i = 0; i < n; i++) {
    const char *a = pcap_strerror(all[i]);
    TEST_ASSERT_NOT_NULL(a);
    TEST_ASSERT_TRUE(strlen(a) > 0);
    TEST_ASSERT_TRUE(strcmp("unknown error", a) != 0);
    for (size_t j = i + 1; j < n; j++) {
      TEST_ASSERT_TRUE(strcmp(a, pcap_strerror(all[j])) != 0);
    }
  }
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status)99));
}

void test_error_message_with_frame(void)
{
  /* Cut in the middle of frame 3's data. */
  uint8_t buf[24 + 3 * (16 + 4)];
  size_t off = make_file_hdr(buf, ORDER_LE, 2, 65535, 1);
  off = add_record(buf, off, ORDER_LE, 1, 0, 4, 4, 4, 0);
  off = add_record(buf, off, ORDER_LE, 1, 0, 4, 4, 4, 0);
  off = add_record(buf, off, ORDER_LE, 1, 0, 4, 4, 4, 0);
  pcap_reader r;
  pcap_record rec;
  pcap_status s;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, off - 2));
  while ((s = pcap_next(&r, &rec)) == PCAP_OK) {
  }
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_REC_DATA, s);

  char msg[PCAP_MSG_LEN];
  TEST_ASSERT_EQUAL_PTR(msg, pcap_error_message(&r, s, msg));
  TEST_ASSERT_EQUAL_STRING("record data runs past the end of the file at frame 3", msg);
}

void test_error_message_file_header_has_no_frame(void)
{
  pcap_reader r;
  char msg[PCAP_MSG_LEN];
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, LE_HDR, 7));
  pcap_error_message(&r, PCAP_ERR_SHORT_FILE_HDR, msg);
  TEST_ASSERT_EQUAL_STRING("file header: file is shorter than the 24 byte pcap header", msg);

  /* Every file header error says where it is, and none fall back to a frame. */
  const pcap_status hdr_errs[] = {
    PCAP_ERR_SHORT_FILE_HDR, PCAP_ERR_PCAPNG, PCAP_ERR_BAD_MAGIC,
    PCAP_ERR_BAD_VERSION, PCAP_ERR_BAD_LINKTYPE,
  };
  const char prefix[] = "file header: ";
  for (size_t i = 0; i < sizeof hdr_errs / sizeof hdr_errs[0]; i++) {
    char m[PCAP_MSG_LEN + GUARD_LEN];
    memset(m, GUARD_BYTE, sizeof m);
    pcap_error_message(&r, hdr_errs[i], m);
    TEST_ASSERT_EQUAL_STRING_LEN(prefix, m, sizeof prefix - 1);
    TEST_ASSERT_EQUAL_STRING(pcap_strerror(hdr_errs[i]), m + sizeof prefix - 1);
    TEST_ASSERT_NULL(strstr(m, " at frame"));
    assert_guard(m, PCAP_MSG_LEN);
  }
}

void test_error_message_longest_fits(void)
{
  /* Every reason with the widest frame number fits in PCAP_MSG_LEN uncut. */
  const pcap_status all[] = {
    PCAP_OK, PCAP_END, PCAP_ERR_SHORT_FILE_HDR, PCAP_ERR_PCAPNG, PCAP_ERR_BAD_MAGIC,
    PCAP_ERR_BAD_VERSION, PCAP_ERR_BAD_LINKTYPE, PCAP_ERR_SHORT_REC_HDR,
    PCAP_ERR_SHORT_REC_DATA, PCAP_ERR_CAPLEN_GT_ORIG, (pcap_status)99,
  };
  const char tail[] = " at frame 18446744073709551615";
  pcap_reader r;
  memset(&r, 0, sizeof r);
  r.frame = UINT64_MAX;
  for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
    char msg[PCAP_MSG_LEN + GUARD_LEN];
    memset(msg, GUARD_BYTE, sizeof msg);
    pcap_error_message(&r, all[i], msg);
    size_t n = strlen(msg);
    TEST_ASSERT_TRUE(n < PCAP_MSG_LEN);
    TEST_ASSERT_TRUE(n >= sizeof tail - 1);
    TEST_ASSERT_EQUAL_STRING(tail, msg + n - (sizeof tail - 1)); /* not cut */
    TEST_ASSERT_EQUAL_STRING_LEN(pcap_strerror(all[i]), msg, n - (sizeof tail - 1));
    assert_guard(msg, PCAP_MSG_LEN);
  }
}

/* ======================================================================
 * Layer 2 helpers
 * ====================================================================== */

#define FRAME(a) (a), sizeof(a)

/* Parse the Ethernet header (must succeed), then IPv4. */
static hdr_status ip_of(const uint8_t *f, size_t n, bool snapped, ipv4_hdr *ip)
{
  eth_hdr e;
  TEST_ASSERT_EQUAL(HDR_OK, eth_parse(f, n, &e));
  TEST_ASSERT_EQUAL_HEX16(ETHERTYPE_IPV4, e.type);
  return ipv4_parse(e.payload, e.payload_len, snapped, ip);
}

/* Parse Ethernet then ARP. */
static hdr_status arp_of(const uint8_t *f, size_t n, arp_hdr *a)
{
  eth_hdr e;
  TEST_ASSERT_EQUAL(HDR_OK, eth_parse(f, n, &e));
  TEST_ASSERT_EQUAL_HEX16(ETHERTYPE_ARP, e.type);
  return arp_parse(e.payload, e.payload_len, a);
}

static const uint8_t LAPTOP_MAC[6] = {0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c};
static const uint8_t ROUTER_MAC[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
#define IP_LAPTOP 0x44550265u /* 68.85.2.101 */
#define IP_ROUTER 0x44550201u /* 68.85.2.1 */
#define IP_GOOGLE 0x40e9a969u /* 64.233.169.105 */
#define IP_10_0_0_1 0x0a000001u
#define IP_10_0_0_2 0x0a000002u

/* ======================================================================
 * Layer 2: Ethernet
 * ====================================================================== */

void test_eth_short(void)
{
  eth_hdr e;
  TEST_ASSERT_EQUAL(HDR_SHORT, eth_parse(FRAME(MAL_1), &e)); /* malformed.txt 1 */
  TEST_ASSERT_EQUAL(HDR_SHORT, eth_parse(DITL_7_ARP_REPLY, 13, &e));
  TEST_ASSERT_EQUAL(HDR_SHORT, eth_parse(DITL_7_ARP_REPLY, 0, &e));
}

void test_eth_exactly_14_bytes(void)
{
  eth_hdr e;
  TEST_ASSERT_EQUAL(HDR_OK, eth_parse(DITL_7_ARP_REPLY, 14, &e));
  TEST_ASSERT_EQUAL_size_t(0, e.payload_len);
}

void test_eth_padded_arp_reply(void)
{
  eth_hdr e;
  TEST_ASSERT_EQUAL(HDR_OK, eth_parse(FRAME(DITL_7_ARP_REPLY), &e));
  TEST_ASSERT_EQUAL_HEX8_ARRAY(LAPTOP_MAC, e.dst, 6);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(ROUTER_MAC, e.src, 6);
  TEST_ASSERT_EQUAL_HEX16(0x0806, e.type);
  TEST_ASSERT_EQUAL_PTR(DITL_7_ARP_REPLY + 14, e.payload);
  TEST_ASSERT_EQUAL_size_t(46, e.payload_len); /* 28 bytes of ARP + 18 padding */
}

void test_eth_other_type(void)
{
  eth_hdr e;
  /* malformed.txt 21: 0x0026 is reported as a type, not taken as an 802.3 length */
  TEST_ASSERT_EQUAL(HDR_OK, eth_parse(FRAME(MAL_21), &e));
  TEST_ASSERT_EQUAL_HEX16(0x0026, e.type);
}

/* ======================================================================
 * Layer 2: ARP
 * ====================================================================== */

void test_arp_short(void)
{
  arp_hdr a;
  TEST_ASSERT_EQUAL(HDR_SHORT, arp_of(FRAME(MAL_3), &a)); /* malformed.txt 3: 20 bytes */
  TEST_ASSERT_EQUAL(HDR_SHORT, arp_parse(DITL_6_ARP_REQUEST + 14, 27, &a));
}

void test_arp_not_ipv4_over_ethernet(void)
{
  arp_hdr a;
  TEST_ASSERT_EQUAL(HDR_ARP_NOT_ETH_IPV4, arp_of(FRAME(MAL_2), &a)); /* malformed.txt 2: hlen 8 */
  TEST_ASSERT_EQUAL_UINT8(8, a.hlen);

  /* Each field on its own, starting from the real request. */
  uint8_t f[sizeof DITL_6_ARP_REQUEST];
  memcpy(f, DITL_6_ARP_REQUEST, sizeof f);
  f[15] = 6; /* hardware type 6 (IEEE 802) */
  TEST_ASSERT_EQUAL(HDR_ARP_NOT_ETH_IPV4, arp_of(FRAME(f), &a));

  memcpy(f, DITL_6_ARP_REQUEST, sizeof f);
  f[16] = 0x86; f[17] = 0xdd; /* protocol type IPv6 */
  TEST_ASSERT_EQUAL(HDR_ARP_NOT_ETH_IPV4, arp_of(FRAME(f), &a));

  memcpy(f, DITL_6_ARP_REQUEST, sizeof f);
  f[18] = 8; /* hardware address length 8 */
  TEST_ASSERT_EQUAL(HDR_ARP_NOT_ETH_IPV4, arp_of(FRAME(f), &a));

  memcpy(f, DITL_6_ARP_REQUEST, sizeof f);
  f[19] = 16; /* protocol address length 16 */
  TEST_ASSERT_EQUAL(HDR_ARP_NOT_ETH_IPV4, arp_of(FRAME(f), &a));
}

void test_arp_request_real(void)
{
  arp_hdr a;
  /* Frame 6: 42 bytes, sent by the laptop before the NIC padded it. */
  TEST_ASSERT_EQUAL(HDR_OK, arp_of(FRAME(DITL_6_ARP_REQUEST), &a));
  TEST_ASSERT_EQUAL_UINT16(ARP_OP_REQUEST, a.op);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(LAPTOP_MAC, a.sha, 6);
  TEST_ASSERT_EQUAL_HEX32(IP_LAPTOP, a.spa);
  TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, a.tpa);
}

void test_arp_reply_real(void)
{
  arp_hdr a;
  /* Frame 7: padded to 60, padding ignored. */
  TEST_ASSERT_EQUAL(HDR_OK, arp_of(FRAME(DITL_7_ARP_REPLY), &a));
  TEST_ASSERT_EQUAL_UINT16(ARP_OP_REPLY, a.op);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(ROUTER_MAC, a.sha, 6);
  TEST_ASSERT_EQUAL_HEX32(IP_ROUTER, a.spa);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(LAPTOP_MAC, a.tha, 6);
  TEST_ASSERT_EQUAL_HEX32(IP_LAPTOP, a.tpa);
}

void test_arp_other_opcode(void)
{
  arp_hdr a;
  TEST_ASSERT_EQUAL(HDR_OK, arp_of(FRAME(MAL_4), &a)); /* malformed.txt 4 */
  TEST_ASSERT_EQUAL_UINT16(3, a.op);
}

/* ======================================================================
 * Layer 2: IPv4
 * ====================================================================== */

void test_ipv4_short(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_SHORT, ip_of(FRAME(MAL_23), false, &ip)); /* malformed.txt 23: 2 bytes */
  TEST_ASSERT_EQUAL(HDR_SHORT, ipv4_parse(DITL_8_DNS_QUERY + 14, 19, false, &ip));
  TEST_ASSERT_EQUAL(HDR_SHORT, ipv4_parse(DITL_8_DNS_QUERY + 14, 19, true, &ip));
}

void test_ipv4_bad_version(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_IP_BAD_VERSION, ip_of(FRAME(MAL_5), false, &ip)); /* malformed.txt 5 */
  TEST_ASSERT_EQUAL_UINT8(6, ip.version);
}

void test_ipv4_ihl_under_5(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_IP_BAD_IHL, ip_of(FRAME(MAL_6), false, &ip)); /* malformed.txt 6 */
  TEST_ASSERT_EQUAL_UINT8(4, ip.ihl);
}

void test_ipv4_ihl_past_capture(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_IP_IHL_PAST_CAPTURE, ip_of(FRAME(MAL_7), false, &ip)); /* malformed.txt 7 */
  /* No snaplen exception for the header itself. */
  TEST_ASSERT_EQUAL(HDR_IP_IHL_PAST_CAPTURE, ip_of(FRAME(MAL_7), true, &ip));
  /* Real options header (IHL 7) cut one byte short. */
  TEST_ASSERT_EQUAL(HDR_IP_IHL_PAST_CAPTURE, ipv4_parse(DITL_23_UDP_IPOPT + 14, 27, true, &ip));
}

void test_ipv4_total_length_shorter_than_header(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_IP_TOTLEN_LT_HDR, ip_of(FRAME(MAL_8), false, &ip)); /* malformed.txt 8 */
  TEST_ASSERT_EQUAL_UINT16(16, ip.total_len);
}

void test_ipv4_total_length_past_capture(void)
{
  ipv4_hdr ip;
  /* malformed.txt 9: total length 1000, caplen == origlen */
  TEST_ASSERT_EQUAL(HDR_IP_TOTLEN_PAST_CAPTURE, ip_of(FRAME(MAL_9), false, &ip));
  /* The same bytes are legal when the snaplen cut the frame. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_9), true, &ip));
  TEST_ASSERT_EQUAL_size_t(13, ip.payload_len);
  TEST_ASSERT_EQUAL_size_t(980, ip.payload_wire_len);
}

void test_ipv4_snaplen_frame(void)
{
  ipv4_hdr ip;
  /* snaplen.pcap frame 15: 96 of 1514 bytes kept. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(SNAP_15_TCP), true, &ip));
  TEST_ASSERT_EQUAL_UINT16(1500, ip.total_len);
  TEST_ASSERT_EQUAL_size_t(62, ip.payload_len);
  TEST_ASSERT_EQUAL_size_t(1480, ip.payload_wire_len);
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_EQUAL(HDR_IP_TOTLEN_PAST_CAPTURE, ip_of(FRAME(SNAP_15_TCP), false, &ip));
}

void test_ipv4_padding_ignored(void)
{
  ipv4_hdr ip;
  /* Frame 14: total length 40 in a 60 byte frame. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_14_TCP_ACK_PAD), false, &ip));
  TEST_ASSERT_EQUAL_UINT16(40, ip.total_len);
  TEST_ASSERT_EQUAL_size_t(20, ip.payload_len); /* not 26 */
  TEST_ASSERT_EQUAL_size_t(20, ip.payload_wire_len);
}

void test_ipv4_with_options(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  /* Frame 23: IHL 7, so UDP starts at byte 28 of the datagram. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_23_UDP_IPOPT), false, &ip));
  TEST_ASSERT_EQUAL_UINT8(7, ip.ihl);
  TEST_ASSERT_EQUAL_size_t(28, ip.hdr_len);
  TEST_ASSERT_EQUAL_PTR(DITL_23_UDP_IPOPT + 14 + 28, ip.payload);
  TEST_ASSERT_EQUAL_size_t(40, ip.payload_len);
  TEST_ASSERT_EQUAL_UINT8(1, ip.ttl);
  TEST_ASSERT_EQUAL_UINT8(IPPROTO_NUM_UDP, ip.proto);
  TEST_ASSERT_EQUAL_HEX32(IP_LAPTOP, ip.src);
  TEST_ASSERT_EQUAL_HEX32(IP_GOOGLE, ip.dst);
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip)); /* checksum covers the options too */
  TEST_ASSERT_EQUAL(HDR_OK, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(41337, u.sport);
  TEST_ASSERT_EQUAL_UINT16(33434, u.dport);
  TEST_ASSERT_EQUAL_UINT16(40, u.len);
  TEST_ASSERT_EQUAL(CK_OK, udp_checksum(ip.src, ip.dst, ip.payload, ip.payload_len, u.len));
}

void test_ipv4_header_checksum(void)
{
  ipv4_hdr ip;
  /* malformed.txt 10: parses, but the checksum is 0x663c instead of 0x66c3. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_10), false, &ip));
  TEST_ASSERT_FALSE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_8_DNS_QUERY), false, &ip));
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_EQUAL_HEX16(0, inet_checksum(DITL_8_DNS_QUERY + 14, 20));
}

void test_ipv4_fragments(void)
{
  ipv4_hdr ip;
  /* malformed.txt 11: more fragments set, checksum valid */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_11), false, &ip));
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_TRUE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0, ip.frag_off);
  TEST_ASSERT_TRUE(ipv4_is_fragment(&ip));
  /* malformed.txt 12: offset 0xb9, MF clear */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_12), false, &ip));
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_FALSE(ip.mf);
  TEST_ASSERT_EQUAL_UINT16(0xb9, ip.frag_off);
  TEST_ASSERT_TRUE(ipv4_is_fragment(&ip));
  /* Frame 10: don't fragment is set, which is not a fragment. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_10_TCP_SYN), false, &ip));
  TEST_ASSERT_TRUE(ip.df);
  TEST_ASSERT_FALSE(ipv4_is_fragment(&ip));
}

void test_ipv4_other_protocol(void)
{
  ipv4_hdr ip;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_20), false, &ip)); /* malformed.txt 20 */
  TEST_ASSERT_TRUE(ipv4_cksum_ok(&ip));
  TEST_ASSERT_FALSE(ipv4_is_fragment(&ip));
  TEST_ASSERT_EQUAL_UINT8(47, ip.proto);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_1, ip.src);
  TEST_ASSERT_EQUAL_HEX32(IP_10_0_0_2, ip.dst);
}

/* ======================================================================
 * Layer 2: TCP
 * ====================================================================== */

void test_tcp_short(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  /* malformed.txt 15: total length 30 leaves 10 TCP bytes */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_15), false, &ip));
  TEST_ASSERT_EQUAL(HDR_SHORT, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL(HDR_SHORT, tcp_parse(DITL_10_TCP_SYN + 34, 19, &t));
}

void test_tcp_data_offset_under_5(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_13), false, &ip)); /* malformed.txt 13 */
  TEST_ASSERT_EQUAL(HDR_TCP_BAD_DOFF, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL_UINT8(4, t.doff);
}

void test_tcp_header_past_capture(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_14), false, &ip)); /* malformed.txt 14 */
  TEST_ASSERT_EQUAL(HDR_TCP_DOFF_PAST_CAPTURE, tcp_parse(ip.payload, ip.payload_len, &t));
  /* Real SYN (32 byte header) with its options cut off. */
  TEST_ASSERT_EQUAL(HDR_TCP_DOFF_PAST_CAPTURE, tcp_parse(DITL_10_TCP_SYN + 34, 31, &t));
}

void test_tcp_syn_real(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  /* Frame 10 */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_10_TCP_SYN), false, &ip));
  TEST_ASSERT_EQUAL(HDR_OK, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL_UINT16(49152, t.sport);
  TEST_ASSERT_EQUAL_UINT16(80, t.dport);
  TEST_ASSERT_EQUAL_UINT32(3127851020u, t.seq);
  TEST_ASSERT_EQUAL_UINT32(0u, t.ack);
  TEST_ASSERT_EQUAL_HEX8(TCP_SYN, t.flags);
  TEST_ASSERT_EQUAL_UINT16(64240, t.win);
  TEST_ASSERT_EQUAL_UINT8(8, t.doff);
  TEST_ASSERT_EQUAL_size_t(32, t.hdr_len);
  TEST_ASSERT_EQUAL_size_t(0, ip.payload_wire_len - t.hdr_len); /* len=0 */
  TEST_ASSERT_EQUAL(CK_OK, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                              ip.payload_len, ip.payload_wire_len));
}

void test_tcp_checksum_detects_changes(void)
{
  uint8_t f[sizeof DITL_10_TCP_SYN];
  ipv4_hdr ip;
  memcpy(f, DITL_10_TCP_SYN, sizeof f);
  f[sizeof f - 1] ^= 0x01; /* last option byte */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(f), false, &ip));
  TEST_ASSERT_EQUAL(CK_BAD, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                               ip.payload_len, ip.payload_wire_len));
  /* The pseudo header counts: right bytes, wrong protocol or address. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_10_TCP_SYN), false, &ip));
  TEST_ASSERT_EQUAL(CK_BAD, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_UDP, ip.payload,
                                               ip.payload_len, ip.payload_wire_len));
  TEST_ASSERT_EQUAL(CK_BAD, transport_checksum(ip.src + 1, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                               ip.payload_len, ip.payload_wire_len));
}

void test_tcp_padded_frame_real(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  /* Frame 14: the checksum covers the 20 bytes the headers say, not the 6 padding bytes. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_14_TCP_ACK_PAD), false, &ip));
  TEST_ASSERT_EQUAL(HDR_OK, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL_HEX8(TCP_ACK, t.flags);
  TEST_ASSERT_EQUAL_size_t(0, ip.payload_wire_len - t.hdr_len);
  TEST_ASSERT_EQUAL(CK_OK, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                              ip.payload_len, ip.payload_wire_len));
  /* Counting the padding as payload would give the wrong answer. */
  TEST_ASSERT_EQUAL(CK_BAD, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                               26, 26));
}

void test_tcp_snapped_is_partial(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(SNAP_15_TCP), true, &ip));
  TEST_ASSERT_EQUAL(HDR_OK, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL_size_t(1460, ip.payload_wire_len - t.hdr_len);
  TEST_ASSERT_EQUAL(CK_PARTIAL, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                                   ip.payload_len, ip.payload_wire_len));
}

void test_tcp_valid_synthetic(void)
{
  ipv4_hdr ip;
  tcp_hdr t;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_22), false, &ip)); /* malformed.txt 22 */
  TEST_ASSERT_EQUAL(HDR_OK, tcp_parse(ip.payload, ip.payload_len, &t));
  TEST_ASSERT_EQUAL_UINT32(1, t.seq);
  TEST_ASSERT_EQUAL_UINT16(1024, t.win);
  TEST_ASSERT_EQUAL(CK_OK, transport_checksum(ip.src, ip.dst, IPPROTO_NUM_TCP, ip.payload,
                                              ip.payload_len, ip.payload_wire_len));
}

/* ======================================================================
 * Layer 2: UDP
 * ====================================================================== */

void test_udp_short(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  /* malformed.txt 18: total length 25 leaves 5 UDP bytes */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_18), false, &ip));
  TEST_ASSERT_EQUAL(HDR_SHORT, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
}

void test_udp_length_under_8(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_16), false, &ip)); /* malformed.txt 16 */
  TEST_ASSERT_EQUAL(HDR_UDP_BAD_LEN, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(4, u.len);
}

void test_udp_length_past_ip_payload(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_17), false, &ip)); /* malformed.txt 17 */
  TEST_ASSERT_EQUAL(HDR_UDP_LEN_PAST_PAYLOAD,
                    udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(200, u.len);
}

void test_udp_length_checked_against_headers_not_capture(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  /* snaplen.pcap frame 1: only 62 UDP bytes captured, UDP length 308 is fine. */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(SNAP_1_DHCP), true, &ip));
  TEST_ASSERT_EQUAL_size_t(62, ip.payload_len);
  TEST_ASSERT_EQUAL(HDR_OK, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(308, u.len);
  TEST_ASSERT_EQUAL_UINT16(68, u.sport);
  TEST_ASSERT_EQUAL_UINT16(67, u.dport);
  TEST_ASSERT_EQUAL(CK_PARTIAL, udp_checksum(ip.src, ip.dst, ip.payload, ip.payload_len, u.len));
}

void test_udp_dns_real(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  /* Frame 8 */
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(DITL_8_DNS_QUERY), false, &ip));
  TEST_ASSERT_EQUAL(HDR_OK, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(51334, u.sport);
  TEST_ASSERT_EQUAL_UINT16(53, u.dport);
  TEST_ASSERT_EQUAL_UINT16(40, u.len); /* equal to the IPv4 payload: allowed */
  TEST_ASSERT_EQUAL_HEX16(0x6a18, u.cksum);
  TEST_ASSERT_EQUAL(CK_OK, udp_checksum(ip.src, ip.dst, ip.payload, ip.payload_len, u.len));

  uint8_t f[sizeof DITL_8_DNS_QUERY];
  memcpy(f, DITL_8_DNS_QUERY, sizeof f);
  f[sizeof f - 1] ^= 0x80;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(f), false, &ip));
  TEST_ASSERT_EQUAL(CK_BAD, udp_checksum(ip.src, ip.dst, ip.payload, ip.payload_len, u.len));
}

void test_udp_checksum_none(void)
{
  ipv4_hdr ip;
  udp_hdr u;
  TEST_ASSERT_EQUAL(HDR_OK, ip_of(FRAME(MAL_19), false, &ip)); /* malformed.txt 19 */
  TEST_ASSERT_EQUAL(HDR_OK, udp_parse(ip.payload, ip.payload_len, ip.payload_wire_len, &u));
  TEST_ASSERT_EQUAL_UINT16(5, u.len - UDP_HDR_LEN);
  TEST_ASSERT_EQUAL(CK_NONE, udp_checksum(ip.src, ip.dst, ip.payload, ip.payload_len, u.len));
}

/* ======================================================================
 * Layer 2: Internet checksum
 * ====================================================================== */

void test_csum_odd_length(void)
{
  const uint8_t b[3] = {0x01, 0x02, 0x03};
  /* 0x0102 + 0x0300 (last byte is the high byte) */
  TEST_ASSERT_EQUAL_HEX32(0x0402u, csum_add(0, b, 3));
  TEST_ASSERT_EQUAL_HEX16(0xfbfd, inet_checksum(b, 3));
  const uint8_t one[1] = {0xab};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~0xab00u, inet_checksum(one, 1));
}

void test_csum_carries_more_than_once(void)
{
  const uint8_t b[6] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  /* 0xffff + 0xffff + 0x0001 = 0x1ffff -> 0x10000 -> 0x0001 */
  TEST_ASSERT_EQUAL_HEX32(0x1ffffu, csum_add(0, b, 6));
  TEST_ASSERT_EQUAL_HEX16(0x0001, csum_fold(0x1ffffu));
  TEST_ASSERT_EQUAL_HEX16(0xfffe, inet_checksum(b, 6));
  TEST_ASSERT_EQUAL_HEX16(0xffff, csum_fold(0xffffffffu));
  TEST_ASSERT_EQUAL_HEX16(0x1234, csum_fold(0x1234u)); /* nothing to fold */
}

void test_csum_large_accumulator_does_not_wrap(void)
{
  /* 0xfffffff0 + 0x0020 = 0x1_00000010 in 64 bits, which folds to 0x0011. */
  const uint8_t w[2] = {0x00, 0x20};
  TEST_ASSERT_EQUAL_HEX16(0x0011, csum_fold(csum_add(0xfffffff0u, w, 2)));
  /* Same on the odd-byte path: 0x80000000 + 0x0100 folds to 0x8100. */
  const uint8_t o[1] = {0x01};
  TEST_ASSERT_EQUAL_HEX16(0x8100, csum_fold(csum_add(0x80000000u, o, 1)));
}

void test_csum_empty(void)
{
  const uint8_t b[1] = {0};
  TEST_ASSERT_EQUAL_HEX32(7u, csum_add(7u, b, 0));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(b, 0));
}

void test_cksum_str(void)
{
  TEST_ASSERT_EQUAL_STRING("ok", cksum_str(CK_OK));
  TEST_ASSERT_EQUAL_STRING("bad", cksum_str(CK_BAD));
  TEST_ASSERT_EQUAL_STRING("none", cksum_str(CK_NONE));
  TEST_ASSERT_EQUAL_STRING("partial", cksum_str(CK_PARTIAL));
  TEST_ASSERT_EQUAL_STRING("unknown", cksum_str((cksum_status)42));
}

/* ======================================================================
 * Layer 2: formatting
 * ====================================================================== */

void test_fmt_mac(void)
{
  char s[MAC_STR_LEN + GUARD_LEN];
  memset(s, GUARD_BYTE, sizeof s);
  TEST_ASSERT_EQUAL_PTR(s, fmt_mac(ROUTER_MAC, s));
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", s);
  const uint8_t bc[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  fmt_mac(bc, s);
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", s); /* lowercase */
  const uint8_t mix[6] = {0x0a, 0xb0, 0x09, 0x90, 0xc3, 0x3c};
  fmt_mac(mix, s);
  TEST_ASSERT_EQUAL_STRING("0a:b0:09:90:c3:3c", s); /* both nibbles, leading zero kept */
  assert_guard(s, MAC_STR_LEN);
}

void test_fmt_ipv4(void)
{
  char s[IPV4_STR_LEN + GUARD_LEN];
  memset(s, GUARD_BYTE, sizeof s);
  TEST_ASSERT_EQUAL_PTR(s, fmt_ipv4(IP_LAPTOP, s));
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", s);
  fmt_ipv4(0, s);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", s);
  fmt_ipv4(0x0a64c809u, s); /* 1, 2 and 3 digit octets, and a 0 inside 100 */
  TEST_ASSERT_EQUAL_STRING("10.100.200.9", s);
  fmt_ipv4(0xffffffffu, s); /* the widest: fills the buffer exactly */
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", s);
  assert_guard(s, IPV4_STR_LEN);
}

void test_fmt_tcp_flags(void)
{
  static const struct {
    uint8_t flags;
    const char *want;
  } cases[] = {
    {0x00, "none"},
    {TCP_ACK, "."},
    {TCP_SYN, "S"},
    {TCP_SYN | TCP_ACK, "S."},
    {TCP_PSH | TCP_ACK, "P."},
    {TCP_FIN | TCP_ACK, "F."},
    {TCP_RST, "R"},
    {TCP_URG, "U"},
    {TCP_ECE, "E"},
    {TCP_CWR, "W"},
    {0xff, "FSRPUEW."},
    {(uint8_t)(0xff & ~TCP_ACK), "FSRPUEW"},
  };
  char s[TCP_FLAGS_STR_LEN + GUARD_LEN];
  memset(s, GUARD_BYTE, sizeof s);
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    TEST_ASSERT_EQUAL_PTR(s, fmt_tcp_flags(cases[i].flags, s));
    TEST_ASSERT_EQUAL_STRING(cases[i].want, s);
  }
  assert_guard(s, TCP_FLAGS_STR_LEN); /* "FSRPUEW." filled it exactly */
}

/* ======================================================================
 * Layer 3 helpers
 * ====================================================================== */

/* Append a record with a copy of a frame. Returns the new offset. */
static size_t add_frame(uint8_t *buf, size_t off, byte_order o, uint32_t sec, uint32_t usec,
                        const uint8_t *frame, uint32_t caplen, uint32_t origlen)
{
  put32(buf + off, sec, o);
  put32(buf + off + 4, usec, o);
  put32(buf + off + 8, caplen, o);
  put32(buf + off + 12, origlen, o);
  memcpy(buf + off + PCAP_REC_HDR_LEN, frame, caplen);
  return off + PCAP_REC_HDR_LEN + caplen;
}

/* Read everything written to f back into buf, NUL-terminated. */
static const char *read_back(FILE *f, char *buf, size_t size)
{
  TEST_ASSERT_EQUAL_INT(0, fflush(f));
  rewind(f);
  size_t n = fread(buf, 1, size - 1, f);
  TEST_ASSERT_FALSE(ferror(f));
  TEST_ASSERT_TRUE_MESSAGE(n < size - 1, "read_back buffer too small");
  buf[n] = '\0';
  return buf;
}

/* What run_report wrote to its two streams, and what it returned. */
typedef struct {
  int rc;
  char out[8192];
  char err[512];
} report_run;

static void run(const uint8_t *buf, size_t len, bool summary_only, report_run *rr)
{
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  rr->rc = run_report(buf, len, summary_only, out, err);
  read_back(out, rr->out, sizeof rr->out);
  read_back(err, rr->err, sizeof rr->err);
  TEST_ASSERT_EQUAL_INT(0, fclose(out));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
}

/* MAL_22 with source and destination swapped (address and port). Swapping
 * leaves both checksums valid: a ones' complement sum does not depend on order. */
static void reverse_mal22(uint8_t f[54])
{
  memcpy(f, MAL_22, 54);
  for (int i = 0; i < 4; i++) {
    uint8_t t = f[26 + i]; f[26 + i] = f[30 + i]; f[30 + i] = t;
  }
  for (int i = 0; i < 2; i++) {
    uint8_t t = f[34 + i]; f[34 + i] = f[36 + i]; f[36 + i] = t;
  }
}

/* malformed.txt as the assignment ships it. */
static const char MALFORMED_TXT[] =
  "1 0.000000 malformed Ethernet\n"
  "2 0.001000 malformed ARP\n"
  "3 0.002000 malformed ARP\n"
  "4 0.003000 ARP op=3\n"
  "5 0.004000 malformed IPv4\n"
  "6 0.005000 malformed IPv4\n"
  "7 0.006000 malformed IPv4\n"
  "8 0.007000 malformed IPv4\n"
  "9 0.008000 malformed IPv4\n"
  "10 0.009000 IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum\n"
  "11 0.010000 IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment\n"
  "12 0.011000 IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment\n"
  "13 0.012000 malformed TCP\n"
  "14 0.013000 malformed TCP\n"
  "15 0.014000 malformed TCP\n"
  "16 0.015000 malformed UDP\n"
  "17 0.016000 malformed UDP\n"
  "18 0.017000 malformed UDP\n"
  "19 0.018000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none\n"
  "20 0.019000 IPv4 10.0.0.1 > 10.0.0.2 proto=47\n"
  "21 0.020000 Ethernet type=0x0026\n"
  "22 0.021000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
  "23 0.022000 malformed IPv4\n"
  "\n"
  "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n"
  "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=54\n";

static const struct {
  const uint8_t *f;
  size_t n;
} MAL_ALL[23] = {
  {FRAME(MAL_1)},  {FRAME(MAL_2)},  {FRAME(MAL_3)},  {FRAME(MAL_4)},  {FRAME(MAL_5)},
  {FRAME(MAL_6)},  {FRAME(MAL_7)},  {FRAME(MAL_8)},  {FRAME(MAL_9)},  {FRAME(MAL_10)},
  {FRAME(MAL_11)}, {FRAME(MAL_12)}, {FRAME(MAL_13)}, {FRAME(MAL_14)}, {FRAME(MAL_15)},
  {FRAME(MAL_16)}, {FRAME(MAL_17)}, {FRAME(MAL_18)}, {FRAME(MAL_19)}, {FRAME(MAL_20)},
  {FRAME(MAL_21)}, {FRAME(MAL_22)}, {FRAME(MAL_23)},
};

/* Rebuild malformed.pcap from its 23 frames: 1 ms apart, caplen == origlen. */
static size_t build_malformed_pcap(uint8_t *buf, byte_order o)
{
  size_t off = make_file_hdr(buf, o, 2, 262144, 1);
  for (uint32_t i = 0; i < 23; i++) {
    off = add_frame(buf, off, o, 1791129600u, i * 1000u, MAL_ALL[i].f,
                    (uint32_t)MAL_ALL[i].n, (uint32_t)MAL_ALL[i].n);
  }
  return off;
}

/* A small capture: a flow in both directions (with a microsecond borrow),
 * UDP, a malformed frame, ARP, and a snapped segment. */
static size_t build_small_pcap(uint8_t *buf, byte_order o)
{
  uint8_t rev[54];
  reverse_mal22(rev);
  size_t off = make_file_hdr(buf, o, 2, 65535, 1);
  off = add_frame(buf, off, o, 1000, 999900, MAL_22, 54, 54);
  off = add_frame(buf, off, o, 1001, 100, rev, 54, 54);
  off = add_frame(buf, off, o, 1002, 500000, MAL_19, sizeof MAL_19, sizeof MAL_19);
  off = add_frame(buf, off, o, 1003, 0, MAL_1, sizeof MAL_1, sizeof MAL_1);
  off = add_frame(buf, off, o, 1003, 1, DITL_7_ARP_REPLY, 60, 60);
  off = add_frame(buf, off, o, 1003, 2, SNAP_15_TCP, sizeof SNAP_15_TCP, 1514);
  return off;
}

static const char SMALL_FRAMES[] =
  "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
  "2 0.000200 TCP 10.0.0.2:80 > 10.0.0.1:5000 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
  "3 1.500100 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none\n"
  "4 2.000100 malformed Ethernet\n"
  "5 2.000101 ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f\n"
  "6 2.000102 TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 ack=3127851098"
  " win=1050 len=1460 cksum=partial\n";
static const char SMALL_FLOWS[] =
  "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=2 bytes=108\n"
  "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=1 bytes=47\n"
  "TCP 64.233.169.105:80 <> 68.85.2.101:49152 packets=1 bytes=1514\n";

/* ======================================================================
 * Layer 3: decode_frame
 * ====================================================================== */

void test_decode_malformed_capture_frames(void)
{
  /* Each description is the malformed.txt line without "<n> <time> ". */
  const char *line = MALFORMED_TXT;
  for (size_t i = 0; i < 23; i++) {
    const char *desc = strchr(strchr(line, ' ') + 1, ' ') + 1;
    const char *nl = strchr(desc, '\n');
    char want[DESC_MAX];
    size_t wl = (size_t)(nl - desc);
    memcpy(want, desc, wl);
    want[wl] = '\0';

    frame_result fr;
    decode_frame(MAL_ALL[i].f, MAL_ALL[i].n, (uint32_t)MAL_ALL[i].n, &fr);
    TEST_ASSERT_EQUAL_STRING(want, fr.desc);
    TEST_ASSERT_EQUAL(i == 18 || i == 21, fr.is_flow); /* frames 19 and 22 */
    line = nl + 1;
  }
}

void test_decode_real_frames(void)
{
  /* Expected values cross-checked against tshark (raw seq/ack, raw window). */
  static const struct {
    const uint8_t *f;
    size_t n;
    uint32_t orig;
    const char *want;
  } cases[] = {
    {FRAME(DITL_6_ARP_REQUEST), 42, "ARP request who-has 68.85.2.1 tell 68.85.2.101"},
    {FRAME(DITL_7_ARP_REPLY), 60, "ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f"},
    {FRAME(DITL_8_DNS_QUERY), 74, "UDP 68.85.2.101:51334 > 68.87.71.226:53 len=32 cksum=ok"},
    {FRAME(DITL_10_TCP_SYN), 66,
     "TCP 68.85.2.101:49152 > 64.233.169.105:80 [S] seq=3127851020 ack=0 win=64240 len=0 cksum=ok"},
    {FRAME(DITL_14_TCP_ACK_PAD), 60,
     "TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 ack=3127851098 win=1050 len=0 cksum=ok"},
    {FRAME(DITL_23_UDP_IPOPT), 82, "UDP 68.85.2.101:41337 > 64.233.169.105:33434 len=32 cksum=ok"},
    {FRAME(SNAP_1_DHCP), 342, "UDP 0.0.0.0:68 > 255.255.255.255:67 len=300 cksum=partial"},
    {FRAME(SNAP_15_TCP), 1514,
     "TCP 64.233.169.105:80 > 68.85.2.101:49152 [.] seq=2215467234 ack=3127851098 win=1050 len=1460 cksum=partial"},
  };
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    frame_result fr;
    decode_frame(cases[i].f, cases[i].n, cases[i].orig, &fr);
    TEST_ASSERT_EQUAL_STRING(cases[i].want, fr.desc);
  }
}

void test_decode_flow_fields(void)
{
  frame_result fr;
  decode_frame(FRAME(DITL_10_TCP_SYN), 66, &fr);
  TEST_ASSERT_TRUE(fr.is_flow);
  TEST_ASSERT_EQUAL_UINT8(IPPROTO_NUM_TCP, fr.proto);
  TEST_ASSERT_EQUAL_HEX32(IP_LAPTOP, fr.src);
  TEST_ASSERT_EQUAL_HEX32(IP_GOOGLE, fr.dst);
  TEST_ASSERT_EQUAL_UINT16(49152, fr.sport);
  TEST_ASSERT_EQUAL_UINT16(80, fr.dport);

  decode_frame(FRAME(DITL_8_DNS_QUERY), 74, &fr);
  TEST_ASSERT_TRUE(fr.is_flow);
  TEST_ASSERT_EQUAL_UINT8(IPPROTO_NUM_UDP, fr.proto);
  TEST_ASSERT_EQUAL_UINT16(53, fr.dport);

  decode_frame(FRAME(DITL_7_ARP_REPLY), 60, &fr);
  TEST_ASSERT_FALSE(fr.is_flow);
}

void test_decode_ipv6_and_no_flags(void)
{
  uint8_t v6[14] = {0};
  v6[12] = 0x86; v6[13] = 0xdd;
  frame_result fr;
  decode_frame(v6, sizeof v6, sizeof v6, &fr);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", fr.desc);
  TEST_ASSERT_FALSE(fr.is_flow);

  /* MAL_22 with SYN cleared; the checksum goes up by the 2 that left the sum. */
  uint8_t f[54];
  memcpy(f, MAL_22, sizeof f);
  f[47] = 0x00;                 /* flags: none */
  f[51] = (uint8_t)(f[51] + 2); /* checksum 0x8407 -> 0x8409 */
  decode_frame(f, sizeof f, sizeof f, &fr);
  TEST_ASSERT_EQUAL_STRING(
    "TCP 10.0.0.1:5000 > 10.0.0.2:80 [none] seq=1 ack=0 win=1024 len=0 cksum=ok", fr.desc);
}

void test_decode_snapped_flag_comes_from_lengths(void)
{
  frame_result fr;
  /* The same 47 bytes: total length 1000 is malformed unless caplen < origlen. */
  decode_frame(FRAME(MAL_9), sizeof MAL_9, &fr);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", fr.desc);
  decode_frame(FRAME(MAL_9), 1014, &fr);
  /* All 13 bytes of the UDP datagram (UDP length 13) were captured, so the
   * checksum can be verified: ok, not partial. This depends on the UDP
   * checksum covering the UDP length (RFC 768) rather than the IPv4 payload
   * length (980), as decided. */
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok", fr.desc);
}

/* ======================================================================
 * Layer 3: time
 * ====================================================================== */

void test_time_diff_usec(void)
{
  TEST_ASSERT_EQUAL_INT64(0, time_diff_usec(1000, 5, 1000, 5));
  TEST_ASSERT_EQUAL_INT64(21101, time_diff_usec(1791129600u, 21101, 1791129600u, 0));
  /* Borrow: 1001.000100 - 1000.999900 */
  TEST_ASSERT_EQUAL_INT64(200, time_diff_usec(1001, 100, 1000, 999900));
  /* Earlier than the first frame */
  TEST_ASSERT_EQUAL_INT64(-500, time_diff_usec(1000, 0, 1000, 500));
  TEST_ASSERT_EQUAL_INT64(-1000001, time_diff_usec(999, 999999, 1001, 0));
  /* Extremes do not overflow */
  TEST_ASSERT_EQUAL_INT64(4294967295LL * 1000000 + 999999,
                          time_diff_usec(0xffffffffu, 999999, 0, 0));
  TEST_ASSERT_EQUAL_INT64(-(4294967295LL * 1000000) - 4294967295LL,
                          time_diff_usec(0, 0, 0xffffffffu, 0xffffffffu));
}

void test_fmt_reltime(void)
{
  char s[RELTIME_STR_LEN + GUARD_LEN];
  memset(s, GUARD_BYTE, sizeof s);
  TEST_ASSERT_EQUAL_PTR(s, fmt_reltime(0, s));
  TEST_ASSERT_EQUAL_STRING("0.000000", s);
  fmt_reltime(21101, s);
  TEST_ASSERT_EQUAL_STRING("0.021101", s);
  fmt_reltime(1204511, s);
  TEST_ASSERT_EQUAL_STRING("1.204511", s);
  fmt_reltime(1000000, s);
  TEST_ASSERT_EQUAL_STRING("1.000000", s);
  fmt_reltime(-500, s);
  TEST_ASSERT_EQUAL_STRING("-0.000500", s);
  fmt_reltime(INT64_MAX, s);
  TEST_ASSERT_EQUAL_STRING("9223372036854.775807", s);
  fmt_reltime(INT64_MIN, s); /* the widest: fills the buffer exactly */
  TEST_ASSERT_EQUAL_STRING("-9223372036854.775808", s);
  assert_guard(s, RELTIME_STR_LEN);
}

/* ======================================================================
 * Layer 3: flow table
 * ====================================================================== */

static frame_result flow_fr(uint8_t proto, uint32_t src, uint16_t sport, uint32_t dst,
                            uint16_t dport)
{
  frame_result fr;
  memset(&fr, 0, sizeof fr);
  fr.is_flow = true;
  fr.proto = proto;
  fr.src = src;
  fr.sport = sport;
  fr.dst = dst;
  fr.dport = dport;
  return fr;
}

void test_flow_both_directions(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_result ab = flow_fr(6, IP_LAPTOP, 49152, IP_GOOGLE, 80);
  frame_result ba = flow_fr(6, IP_GOOGLE, 80, IP_LAPTOP, 49152);
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 66));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ba, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 54));
  TEST_ASSERT_EQUAL_size_t(1, t.n);
  /* Side A is the source of the first packet. */
  TEST_ASSERT_EQUAL_HEX32(IP_LAPTOP, t.v[0].a_ip);
  TEST_ASSERT_EQUAL_UINT16(49152, t.v[0].a_port);
  TEST_ASSERT_EQUAL_HEX32(IP_GOOGLE, t.v[0].b_ip);
  TEST_ASSERT_EQUAL_UINT16(80, t.v[0].b_port);
  TEST_ASSERT_EQUAL_UINT64(3, t.v[0].packets);
  TEST_ASSERT_EQUAL_UINT64(180, t.v[0].bytes);
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.v);
  TEST_ASSERT_EQUAL_size_t(0, t.n);
  TEST_ASSERT_EQUAL_size_t(0, t.cap);
}

void test_flow_first_seen_from_server_side(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_result ba = flow_fr(17, IP_GOOGLE, 53, IP_LAPTOP, 5353);
  frame_result ab = flow_fr(17, IP_LAPTOP, 5353, IP_GOOGLE, 53);
  TEST_ASSERT_TRUE(flow_table_add(&t, &ba, 100));
  TEST_ASSERT_TRUE(flow_table_add(&t, &ab, 50));
  TEST_ASSERT_EQUAL_size_t(1, t.n);
  TEST_ASSERT_EQUAL_HEX32(IP_GOOGLE, t.v[0].a_ip); /* whoever spoke first */
  TEST_ASSERT_EQUAL_UINT16(53, t.v[0].a_port);
  flow_table_free(&t);
}

void test_flow_distinct_keys(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_result base = flow_fr(6, IP_10_0_0_1, 5000, IP_10_0_0_2, 80);
  frame_result udp = flow_fr(17, IP_10_0_0_1, 5000, IP_10_0_0_2, 80);       /* other protocol */
  frame_result other_b = flow_fr(6, IP_10_0_0_1, 5000, IP_GOOGLE, 80);      /* same A, other B */
  frame_result other_port = flow_fr(6, IP_10_0_0_2, 80, IP_10_0_0_1, 5001); /* reversed, one port off */
  frame_result same_ends = flow_fr(6, IP_10_0_0_2, 5000, IP_10_0_0_1, 80);  /* ports not swapped */
  frame_result rev_b_off = flow_fr(6, IP_10_0_0_2, 81, IP_10_0_0_1, 5000);  /* dst is A, src is not B */
  TEST_ASSERT_TRUE(flow_table_add(&t, &base, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_b, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &other_port, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &same_ends, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &rev_b_off, 1));
  TEST_ASSERT_EQUAL_size_t(6, t.n);
  for (size_t i = 0; i < t.n; i++) {
    TEST_ASSERT_EQUAL_UINT64(1, t.v[i].packets);
  }
  flow_table_free(&t);
}

void test_flow_table_grows_and_keeps_order(void)
{
  flow_table t;
  flow_table_init(&t);
  for (uint16_t i = 0; i < 40; i++) {
    frame_result fr = flow_fr(6, IP_LAPTOP, (uint16_t)(1000 + i), IP_GOOGLE, 80);
    TEST_ASSERT_TRUE(flow_table_add(&t, &fr, 100));
  }
  frame_result back = flow_fr(6, IP_GOOGLE, 80, IP_LAPTOP, 1037);
  TEST_ASSERT_TRUE(flow_table_add(&t, &back, 60));
  TEST_ASSERT_EQUAL_size_t(40, t.n);
  TEST_ASSERT_TRUE(t.cap >= 40);
  for (uint16_t i = 0; i < 40; i++) {
    TEST_ASSERT_EQUAL_UINT16(1000 + i, t.v[i].a_port);
  }
  TEST_ASSERT_EQUAL_UINT64(2, t.v[37].packets);
  TEST_ASSERT_EQUAL_UINT64(160, t.v[37].bytes);
  flow_table_free(&t);
}

void test_flow_table_limit(void)
{
  flow_table t;
  flow_table_init(&t);
  TEST_ASSERT_EQUAL_size_t(SIZE_MAX / sizeof(flow), t.max);
  /* A limit that is not a multiple of the growth: capacity goes 8, then 10 (not 16). */
  t.max = 10;
  for (uint16_t i = 0; i < 10; i++) {
    frame_result fr = flow_fr(17, IP_LAPTOP, (uint16_t)(2000 + i), IP_ROUTER, 53);
    TEST_ASSERT_TRUE(flow_table_add(&t, &fr, 70));
  }
  TEST_ASSERT_EQUAL_size_t(10, t.n);
  TEST_ASSERT_EQUAL_size_t(10, t.cap);
  /* Full: a new flow is refused and the table is unchanged ... */
  frame_result extra = flow_fr(17, IP_LAPTOP, 3000, IP_ROUTER, 53);
  TEST_ASSERT_FALSE(flow_table_add(&t, &extra, 70));
  TEST_ASSERT_EQUAL_size_t(10, t.n);
  /* ... but packets of existing flows are still counted. */
  frame_result back = flow_fr(17, IP_ROUTER, 53, IP_LAPTOP, 2009);
  TEST_ASSERT_TRUE(flow_table_add(&t, &back, 90));
  TEST_ASSERT_EQUAL_UINT64(2, t.v[9].packets);
  TEST_ASSERT_EQUAL_UINT64(160, t.v[9].bytes);
  flow_table_free(&t);
}

void test_flow_table_print(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_result tcp = flow_fr(6, IP_LAPTOP, 49152, IP_GOOGLE, 80);
  frame_result udp = flow_fr(17, IP_LAPTOP, 51334, 0x445747e2u, 53);
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 4000));
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 74));
  TEST_ASSERT_TRUE(flow_table_add(&t, &tcp, 403));

  FILE *f = tmpfile();
  TEST_ASSERT_NOT_NULL(f);
  TEST_ASSERT_TRUE(flow_table_print(&t, f));
  char buf[256];
  TEST_ASSERT_EQUAL_STRING("TCP 68.85.2.101:49152 <> 64.233.169.105:80 packets=2 bytes=4403\n"
                           "UDP 68.85.2.101:51334 <> 68.87.71.226:53 packets=1 bytes=74\n",
                           read_back(f, buf, sizeof buf));
  TEST_ASSERT_EQUAL_INT(0, fclose(f));

  /* An empty table prints nothing. */
  flow_table_free(&t);
  f = tmpfile();
  TEST_ASSERT_NOT_NULL(f);
  TEST_ASSERT_TRUE(flow_table_print(&t, f));
  TEST_ASSERT_EQUAL_STRING("", read_back(f, buf, sizeof buf));
  TEST_ASSERT_EQUAL_INT(0, fclose(f));
}

/* ======================================================================
 * Layer 3: run_report
 * ====================================================================== */

void test_report_malformed_capture_matches_expected(void)
{
  static uint8_t buf[4096];
  static report_run rr;
  size_t len = build_malformed_pcap(buf, ORDER_LE);
  run(buf, len, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_EQUAL_STRING(MALFORMED_TXT, rr.out);
  TEST_ASSERT_EQUAL_STRING("", rr.err);

  /* Written by a big endian machine: the same report. */
  len = build_malformed_pcap(buf, ORDER_BE);
  run(buf, len, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_EQUAL_STRING(MALFORMED_TXT, rr.out);
}

void test_report_small_capture(void)
{
  static uint8_t buf[1024];
  static report_run rr;
  char want[2048];
  size_t len = build_small_pcap(buf, ORDER_BE);
  run(buf, len, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_TRUE(snprintf(want, sizeof want, "%s\n%s", SMALL_FRAMES, SMALL_FLOWS) > 0);
  TEST_ASSERT_EQUAL_STRING(want, rr.out);
  TEST_ASSERT_EQUAL_STRING("", rr.err);
}

void test_report_summary_only(void)
{
  static uint8_t buf[1024];
  static report_run rr;
  size_t len = build_small_pcap(buf, ORDER_LE);
  run(buf, len, true, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_EQUAL_STRING(SMALL_FLOWS, rr.out); /* no frame lines, no blank line */
  TEST_ASSERT_EQUAL_STRING("", rr.err);
}

void test_report_truncated_capture(void)
{
  static uint8_t buf[1024];
  static report_run rr;
  size_t len = build_small_pcap(buf, ORDER_LE);
  /* Cut in the middle of frame 6's data. */
  run(buf, len - 10, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, rr.rc);
  /* Frames 1-5 stay; no blank line, no summary. */
  char want[2048];
  const char *f6 = strstr(SMALL_FRAMES, "6 2.000102");
  TEST_ASSERT_NOT_NULL(f6);
  size_t keep = (size_t)(f6 - SMALL_FRAMES);
  memcpy(want, SMALL_FRAMES, keep);
  want[keep] = '\0';
  TEST_ASSERT_EQUAL_STRING(want, rr.out);
  TEST_ASSERT_EQUAL_STRING("myapp: record data runs past the end of the file at frame 6\n", rr.err);

  /* The same with -s: nothing on stdout at all. */
  run(buf, len - 10, true, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, rr.rc);
  TEST_ASSERT_EQUAL_STRING("", rr.out);
  TEST_ASSERT_EQUAL_STRING("myapp: record data runs past the end of the file at frame 6\n", rr.err);

  /* Cut inside frame 2's record header (frame 1 is 16 + 54 bytes). */
  run(buf, 24 + 70 + 5, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, rr.rc);
  TEST_ASSERT_EQUAL_STRING("myapp: record header runs past the end of the file at frame 2\n", rr.err);
}

void test_report_bad_file_header(void)
{
  static report_run rr;
  uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a};
  run(ng, sizeof ng, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, rr.rc);
  TEST_ASSERT_EQUAL_STRING("", rr.out);
  TEST_ASSERT_EQUAL_STRING(
    "myapp: file header: file is pcapng, not pcap (save it as Wireshark/tcpdump - pcap)\n",
    rr.err);

  run(LE_HDR, 7, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, rr.rc);
  TEST_ASSERT_EQUAL_STRING("", rr.out);
  TEST_ASSERT_EQUAL_STRING("myapp: file header: file is shorter than the 24 byte pcap header\n",
                           rr.err);
}

void test_report_empty_capture(void)
{
  static report_run rr;
  run(LE_HDR, sizeof LE_HDR, false, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_EQUAL_STRING("\n", rr.out);
  run(LE_HDR, sizeof LE_HDR, true, &rr);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, rr.rc);
  TEST_ASSERT_EQUAL_STRING("", rr.out);
}

void test_report_flow_cannot_be_stored(void)
{
  /* A table with room for one flow: frames 1 and 2 share it, and frame 3
   * (UDP) is a second flow, so the report stops there as it would if
   * realloc failed. */
  static uint8_t buf[1024];
  size_t len = build_small_pcap(buf, ORDER_LE);
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  flow_table flows;
  flow_table_init(&flows);
  flows.max = 1;
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, run_report_flows(buf, len, false, &flows, out, err));
  TEST_ASSERT_EQUAL_size_t(1, flows.n);
  TEST_ASSERT_EQUAL_UINT64(2, flows.v[0].packets);
  flow_table_free(&flows);

  /* Frames 1-3 are written (frame 3's line comes before its flow is
   * counted), then the message, and no blank line or summary. */
  char obuf[2048], ebuf[256], want[2048];
  const char *f4 = strstr(SMALL_FRAMES, "4 2.000100");
  TEST_ASSERT_NOT_NULL(f4);
  size_t keep = (size_t)(f4 - SMALL_FRAMES);
  memcpy(want, SMALL_FRAMES, keep);
  want[keep] = '\0';
  TEST_ASSERT_EQUAL_STRING(want, read_back(out, obuf, sizeof obuf));
  TEST_ASSERT_EQUAL_STRING("myapp: out of memory\n", read_back(err, ebuf, sizeof ebuf));
  TEST_ASSERT_EQUAL_INT(0, fclose(out));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
}

void test_report_write_errors(void)
{
  static uint8_t buf[1024];
  size_t len = build_small_pcap(buf, ORDER_LE);
  char ebuf[256];
  FILE *err;
  FILE *out;

  /* A read-only stream fails on the first write: a frame line, ... */
  out = fopen("/dev/null", "r");
  err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, run_report(buf, len, false, out, err));
  TEST_ASSERT_EQUAL_STRING("myapp: error writing output\n", read_back(err, ebuf, sizeof ebuf));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
  /* ... a flow line (-s), ... */
  clearerr(out);
  err = tmpfile();
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, run_report(buf, len, true, out, err));
  TEST_ASSERT_EQUAL_STRING("myapp: error writing output\n", read_back(err, ebuf, sizeof ebuf));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
  /* ... or the blank line of an empty capture. */
  clearerr(out);
  err = tmpfile();
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, run_report(LE_HDR, sizeof LE_HDR, false, out, err));
  TEST_ASSERT_EQUAL_STRING("myapp: error writing output\n", read_back(err, ebuf, sizeof ebuf));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
  TEST_ASSERT_EQUAL_INT(0, fclose(out));

  /* A full disk: writes are buffered and succeed, the final flush fails. */
  out = fopen("/dev/full", "w");
  err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  TEST_ASSERT_EQUAL_INT(EXIT_BAD_FILE, run_report(buf, len, false, out, err));
  TEST_ASSERT_EQUAL_STRING("myapp: error writing output\n", read_back(err, ebuf, sizeof ebuf));
  TEST_ASSERT_EQUAL_INT(0, fclose(err));
  (void)fclose(out); /* fails again on /dev/full, as expected */
}

int main(void) {
  UNITY_BEGIN();

  RUN_TEST(test_get_u16_both_orders);
  RUN_TEST(test_get_u32_both_orders);

  RUN_TEST(test_open_valid_le_header);
  RUN_TEST(test_open_valid_be_header);
  RUN_TEST(test_open_minor_version_not_checked);
  RUN_TEST(test_open_header_cut_at_every_length);
  RUN_TEST(test_open_empty_null_buffer);
  RUN_TEST(test_open_bad_magic);
  RUN_TEST(test_open_pcapng_magic);
  RUN_TEST(test_open_wrong_version);
  RUN_TEST(test_open_wrong_linktype);

  RUN_TEST(test_next_zero_records);
  RUN_TEST(test_next_two_records_le);
  RUN_TEST(test_next_two_records_be);
  RUN_TEST(test_next_snaplen_record_accepted);
  RUN_TEST(test_next_zero_length_record);
  RUN_TEST(test_next_record_header_cut);
  RUN_TEST(test_next_record_data_cut);
  RUN_TEST(test_next_record_huge_caplen);
  RUN_TEST(test_next_caplen_greater_than_origlen);

  RUN_TEST(test_strerror_every_status);
  RUN_TEST(test_error_message_with_frame);
  RUN_TEST(test_error_message_file_header_has_no_frame);
  RUN_TEST(test_error_message_longest_fits);

  RUN_TEST(test_eth_short);
  RUN_TEST(test_eth_exactly_14_bytes);
  RUN_TEST(test_eth_padded_arp_reply);
  RUN_TEST(test_eth_other_type);
  RUN_TEST(test_arp_short);
  RUN_TEST(test_arp_not_ipv4_over_ethernet);
  RUN_TEST(test_arp_request_real);
  RUN_TEST(test_arp_reply_real);
  RUN_TEST(test_arp_other_opcode);
  RUN_TEST(test_ipv4_short);
  RUN_TEST(test_ipv4_bad_version);
  RUN_TEST(test_ipv4_ihl_under_5);
  RUN_TEST(test_ipv4_ihl_past_capture);
  RUN_TEST(test_ipv4_total_length_shorter_than_header);
  RUN_TEST(test_ipv4_total_length_past_capture);
  RUN_TEST(test_ipv4_snaplen_frame);
  RUN_TEST(test_ipv4_padding_ignored);
  RUN_TEST(test_ipv4_with_options);
  RUN_TEST(test_ipv4_header_checksum);
  RUN_TEST(test_ipv4_fragments);
  RUN_TEST(test_ipv4_other_protocol);
  RUN_TEST(test_tcp_short);
  RUN_TEST(test_tcp_data_offset_under_5);
  RUN_TEST(test_tcp_header_past_capture);
  RUN_TEST(test_tcp_syn_real);
  RUN_TEST(test_tcp_checksum_detects_changes);
  RUN_TEST(test_tcp_padded_frame_real);
  RUN_TEST(test_tcp_snapped_is_partial);
  RUN_TEST(test_tcp_valid_synthetic);
  RUN_TEST(test_udp_short);
  RUN_TEST(test_udp_length_under_8);
  RUN_TEST(test_udp_length_past_ip_payload);
  RUN_TEST(test_udp_length_checked_against_headers_not_capture);
  RUN_TEST(test_udp_dns_real);
  RUN_TEST(test_udp_checksum_none);
  RUN_TEST(test_csum_odd_length);
  RUN_TEST(test_csum_carries_more_than_once);
  RUN_TEST(test_csum_large_accumulator_does_not_wrap);
  RUN_TEST(test_csum_empty);
  RUN_TEST(test_cksum_str);
  RUN_TEST(test_fmt_mac);
  RUN_TEST(test_fmt_ipv4);
  RUN_TEST(test_fmt_tcp_flags);

  RUN_TEST(test_decode_malformed_capture_frames);
  RUN_TEST(test_decode_real_frames);
  RUN_TEST(test_decode_flow_fields);
  RUN_TEST(test_decode_ipv6_and_no_flags);
  RUN_TEST(test_decode_snapped_flag_comes_from_lengths);
  RUN_TEST(test_time_diff_usec);
  RUN_TEST(test_fmt_reltime);
  RUN_TEST(test_flow_both_directions);
  RUN_TEST(test_flow_first_seen_from_server_side);
  RUN_TEST(test_flow_distinct_keys);
  RUN_TEST(test_flow_table_grows_and_keeps_order);
  RUN_TEST(test_flow_table_limit);
  RUN_TEST(test_flow_table_print);
  RUN_TEST(test_report_malformed_capture_matches_expected);
  RUN_TEST(test_report_small_capture);
  RUN_TEST(test_report_summary_only);
  RUN_TEST(test_report_truncated_capture);
  RUN_TEST(test_report_bad_file_header);
  RUN_TEST(test_report_empty_capture);
  RUN_TEST(test_report_flow_cannot_be_stored);
  RUN_TEST(test_report_write_errors);
  return UNITY_END();
}

```

### vectors.h

```c

/* Test vectors copied byte for byte with xxd from p4-captures/. Generated; do not edit. */
#ifndef TEST_VECTORS_H
#define TEST_VECTORS_H

#include <stdint.h>

/* day-in-the-life.pcap frame 6: ARP request, 42 bytes, not padded (42 bytes at file offset 1558) */
static const uint8_t DITL_6_ARP_REQUEST[] = {
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x00, 0x16,
  0x3e, 0x1a, 0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x44, 0x55, 0x02, 0x01
};

/* day-in-the-life.pcap frame 7: ARP reply, padded to 60 (60 bytes at file offset 1616) */
static const uint8_t DITL_7_ARP_REPLY[] = {
  0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
  0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x00, 0x22,
  0x5f, 0x4d, 0x5e, 0x6f, 0x44, 0x55, 0x02, 0x01, 0x00, 0x16, 0x3e, 0x1a,
  0x2b, 0x3c, 0x44, 0x55, 0x02, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* day-in-the-life.pcap frame 8: DNS query over UDP (74 bytes at file offset 1692) */
static const uint8_t DITL_8_DNS_QUERY[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x2c, 0x01, 0x00, 0x00, 0x40, 0x11,
  0x7b, 0xbd, 0x44, 0x55, 0x02, 0x65, 0x44, 0x57, 0x47, 0xe2, 0xc8, 0x86,
  0x00, 0x35, 0x00, 0x28, 0x6a, 0x18, 0x6b, 0x2f, 0x01, 0x00, 0x00, 0x01,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77, 0x06, 0x67,
  0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01,
  0x00, 0x01
};

/* day-in-the-life.pcap frame 10: TCP SYN with options (66 bytes at file offset 1888) */
static const uint8_t DITL_10_TCP_SYN[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x34, 0x8a, 0x3e, 0x40, 0x00, 0x40, 0x06,
  0x7f, 0x79, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0xc0, 0x00,
  0x00, 0x50, 0xba, 0x6f, 0x38, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x80, 0x02,
  0xfa, 0xf0, 0x90, 0x47, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x01, 0x03,
  0x03, 0x07, 0x01, 0x01, 0x04, 0x02
};

/* day-in-the-life.pcap frame 14: TCP ACK padded to 60, total length 40 (60 bytes at file offset 2269) */
static const uint8_t DITL_14_TCP_ACK_PAD[] = {
  0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x1f, 0x02, 0x40, 0x00, 0x76, 0x06,
  0xb4, 0xc1, 0x40, 0xe9, 0xa9, 0x69, 0x44, 0x55, 0x02, 0x65, 0x00, 0x50,
  0xc0, 0x00, 0x84, 0x0d, 0x58, 0xe2, 0xba, 0x6f, 0x38, 0x5a, 0x50, 0x10,
  0x04, 0x1a, 0xea, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* day-in-the-life.pcap frame 23: UDP traceroute probe, IPv4 IHL 7 (82 bytes at file offset 6499) */
static const uint8_t DITL_23_UDP_IPOPT[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x47, 0x00, 0x00, 0x44, 0x41, 0xaa, 0x00, 0x00, 0x01, 0x11,
  0x39, 0xec, 0x44, 0x55, 0x02, 0x65, 0x40, 0xe9, 0xa9, 0x69, 0x07, 0x07,
  0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa1, 0x79, 0x82, 0x9a, 0x00, 0x28,
  0xb5, 0x78, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
  0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55,
  0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f
};

/* snaplen.pcap frame 1: DHCP Discover cut to 96 of 342 (96 bytes at file offset 40) */
static const uint8_t SNAP_1_DHCP[] = {
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x01, 0x48, 0x00, 0x00, 0x00, 0x00, 0x80, 0x11,
  0x39, 0xa6, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x44,
  0x00, 0x43, 0x01, 0x34, 0xc5, 0xbf, 0x01, 0x01, 0x06, 0x00, 0x39, 0x03,
  0xf3, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16,
  0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* snaplen.pcap frame 15: HTTP segment cut to 96 of 1514 (96 bytes at file offset 1326) */
static const uint8_t SNAP_15_TCP[] = {
  0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c, 0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f,
  0x08, 0x00, 0x45, 0x00, 0x05, 0xdc, 0x1f, 0x03, 0x40, 0x00, 0x76, 0x06,
  0xaf, 0x0c, 0x40, 0xe9, 0xa9, 0x69, 0x44, 0x55, 0x02, 0x65, 0x00, 0x50,
  0xc0, 0x00, 0x84, 0x0d, 0x58, 0xe2, 0xba, 0x6f, 0x38, 0x5a, 0x50, 0x10,
  0x04, 0x1a, 0xf9, 0x6c, 0x00, 0x00, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31,
  0x2e, 0x31, 0x20, 0x32, 0x30, 0x30, 0x20, 0x4f, 0x4b, 0x0d, 0x0a, 0x43,
  0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x54, 0x79, 0x70, 0x65, 0x3a,
  0x20, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x68, 0x74, 0x6d, 0x6c, 0x0d, 0x0a
};

/* malformed.pcap frame 1: see malformed.txt line 1 (10 bytes at file offset 40) */
static const uint8_t MAL_1[] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* malformed.pcap frame 2: see malformed.txt line 2 (46 bytes at file offset 66) */
static const uint8_t MAL_2[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x08, 0x04, 0x00, 0x01, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* malformed.pcap frame 3: see malformed.txt line 3 (34 bytes at file offset 128) */
static const uint8_t MAL_3[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x03, 0x00, 0x16,
  0x3e, 0x1a, 0x2b, 0x3c, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00
};

/* malformed.pcap frame 4: see malformed.txt line 4 (42 bytes at file offset 178) */
static const uint8_t MAL_4[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x03, 0x00, 0x16,
  0x3e, 0x1a, 0x2b, 0x3c, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x0a, 0x00, 0x00, 0x02
};

/* malformed.pcap frame 5: see malformed.txt line 5 (47 bytes at file offset 236) */
static const uint8_t MAL_5[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x65, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x46, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 6: see malformed.txt line 6 (47 bytes at file offset 299) */
static const uint8_t MAL_6[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x44, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x67, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 7: see malformed.txt line 7 (34 bytes at file offset 362) */
static const uint8_t MAL_7[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x4f, 0x00, 0x00, 0x14, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x5c, 0xd0, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
};

/* malformed.pcap frame 8: see malformed.txt line 8 (47 bytes at file offset 412) */
static const uint8_t MAL_8[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x10, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0xd4, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 9: see malformed.txt line 9 (47 bytes at file offset 475) */
static const uint8_t MAL_9[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x03, 0xe8, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x62, 0xfc, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 10: see malformed.txt line 10 (47 bytes at file offset 538) */
static const uint8_t MAL_10[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0x3c, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 11: see malformed.txt line 11 (47 bytes at file offset 601) */
static const uint8_t MAL_11[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x20, 0x00, 0x40, 0x11,
  0x46, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 12: see malformed.txt line 12 (47 bytes at file offset 664) */
static const uint8_t MAL_12[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0xb9, 0x40, 0x11,
  0x66, 0x0a, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 13: see malformed.txt line 13 (54 bytes at file offset 727) */
static const uint8_t MAL_13[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
  0x66, 0xc7, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x40, 0x02,
  0x04, 0x00, 0x84, 0x07, 0x00, 0x00
};

/* malformed.pcap frame 14: see malformed.txt line 14 (54 bytes at file offset 797) */
static const uint8_t MAL_14[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
  0x66, 0xc7, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x02,
  0x04, 0x00, 0x84, 0x07, 0x00, 0x00
};

/* malformed.pcap frame 15: see malformed.txt line 15 (44 bytes at file offset 867) */
static const uint8_t MAL_15[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x1e, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
  0x66, 0xd1, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* malformed.pcap frame 16: see malformed.txt line 16 (47 bytes at file offset 927) */
static const uint8_t MAL_16[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x04, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 17: see malformed.txt line 17 (47 bytes at file offset 990) */
static const uint8_t MAL_17[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0xc8, 0x7d, 0x07, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 18: see malformed.txt line 18 (39 bytes at file offset 1053) */
static const uint8_t MAL_18[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x19, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0xcb, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x00, 0x00,
  0x00, 0x00, 0x00
};

/* malformed.pcap frame 19: see malformed.txt line 19 (47 bytes at file offset 1108) */
static const uint8_t MAL_19[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x21, 0x00, 0x07, 0x00, 0x00, 0x40, 0x11,
  0x66, 0xc3, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x17, 0x70, 0x00, 0x0d, 0x00, 0x00, 0x68, 0x65, 0x6c, 0x6c, 0x6f
};

/* malformed.pcap frame 20: see malformed.txt line 20 (42 bytes at file offset 1171) */
static const uint8_t MAL_20[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x1c, 0x00, 0x07, 0x00, 0x00, 0x40, 0x2f,
  0x66, 0xaa, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* malformed.pcap frame 21: see malformed.txt line 21 (52 bytes at file offset 1229) */
static const uint8_t MAL_21[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x00, 0x26, 0x42, 0x42, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00
};

/* malformed.pcap frame 22: see malformed.txt line 22 (54 bytes at file offset 1297) */
static const uint8_t MAL_22[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00, 0x00, 0x28, 0x00, 0x07, 0x00, 0x00, 0x40, 0x06,
  0x66, 0xc7, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02, 0x13, 0x88,
  0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02,
  0x04, 0x00, 0x84, 0x07, 0x00, 0x00
};

/* malformed.pcap frame 23: see malformed.txt line 23 (16 bytes at file offset 1367) */
static const uint8_t MAL_23[] = {
  0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f, 0x00, 0x16, 0x3e, 0x1a, 0x2b, 0x3c,
  0x08, 0x00, 0x45, 0x00
};

#endif

```

## Scripts Files
Report generated on 12/04/2026 at 23:20:09


---

## End of Report

SHA-256 Hash of the report: a620ef0c5533df0dcd18fd18181b3c5883f9073df6a7345f7d6544d233b6fd54

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: antoines21/cs425-p4
- The repository visibility is private.
- The workflow was triggered by antoines21
