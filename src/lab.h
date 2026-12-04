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
