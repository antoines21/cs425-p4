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
