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

/* Format the description; false only if vsnprintf fails or truncates. */
__attribute__((format(printf, 2, 3)))
static bool set_desc(frame_result *out, const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(out->desc, sizeof out->desc, fmt, ap);
  va_end(ap);
  if (n < 0) // GCOVR_EXCL_START
  {
    return false; // vsnprintf failed
  } // GCOVR_EXCL_STOP
  return (size_t)n < sizeof out->desc;
}

static bool decode_arp(const eth_hdr *e, frame_result *out)
{
  arp_hdr a;
  char spa[IPV4_STR_LEN], tpa[IPV4_STR_LEN], sha[MAC_STR_LEN];

  if (arp_parse(e->payload, e->payload_len, &a) != HDR_OK)
  {
    return set_desc(out, "malformed ARP");
  }
  bool ok = fmt_ipv4(a.spa, spa, sizeof spa);
  ok &= fmt_ipv4(a.tpa, tpa, sizeof tpa);
  ok &= fmt_mac(a.sha, sha, sizeof sha);
  if (!ok) // GCOVR_EXCL_START: buffers are sized by *_STR_LEN; only snprintf can fail
  {
    return false;
  } // GCOVR_EXCL_STOP

  if (a.op == ARP_OP_REQUEST)
  {
    return set_desc(out, "ARP request who-has %s tell %s", tpa, spa);
  }
  if (a.op == ARP_OP_REPLY)
  {
    return set_desc(out, "ARP reply %s is-at %s", spa, sha);
  }
  return set_desc(out, "ARP op=%u", (unsigned)a.op);
}

static bool decode_tcp(const ipv4_hdr *ip, const char *src, const char *dst, frame_result *out)
{
  tcp_hdr t;
  char flags[TCP_FLAGS_STR_LEN];

  if (tcp_parse(ip->payload, ip->payload_len, &t) != HDR_OK)
  {
    return set_desc(out, "malformed TCP");
  }
  if (!fmt_tcp_flags(t.flags, flags, sizeof flags)) // GCOVR_EXCL_START: sized buffer
  {
    return false;
  } // GCOVR_EXCL_STOP

  /* By the headers, never the frame. tcp_parse() guarantees
   * hdr_len <= payload_len <= payload_wire_len, so this cannot wrap. */
  size_t len = ip->payload_wire_len - t.hdr_len;
  cksum_status ck = transport_checksum(ip->src, ip->dst, (uint8_t)IPPROTO_NUM_TCP, ip->payload,
                                       ip->payload_len, ip->payload_wire_len);

  out->is_flow = true;
  out->proto = (uint8_t)IPPROTO_NUM_TCP;
  out->sport = t.sport;
  out->dport = t.dport;
  return set_desc(out, "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
                       " win=%u len=%zu cksum=%s",
                  src, (unsigned)t.sport, dst, (unsigned)t.dport, flags, t.seq, t.ack,
                  (unsigned)t.win, len, cksum_str(ck));
}

static bool decode_udp(const ipv4_hdr *ip, const char *src, const char *dst, frame_result *out)
{
  udp_hdr u;

  if (udp_parse(ip->payload, ip->payload_len, ip->payload_wire_len, &u) != HDR_OK)
  {
    return set_desc(out, "malformed UDP");
  }
  /* The checksum covers the UDP length (RFC 768). udp_parse() has checked
   * it is no longer than the IPv4 payload. */
  cksum_status ck = udp_checksum(ip->src, ip->dst, ip->payload, ip->payload_len, u.len);

  out->is_flow = true;
  out->proto = (uint8_t)IPPROTO_NUM_UDP;
  out->sport = u.sport;
  out->dport = u.dport;
  return set_desc(out, "UDP %s:%u > %s:%u len=%u cksum=%s", src, (unsigned)u.sport, dst,
                  (unsigned)u.dport, (unsigned)(u.len - UDP_HDR_LEN), cksum_str(ck));
}

static bool decode_ipv4(const eth_hdr *e, bool snapped, frame_result *out)
{
  ipv4_hdr ip;
  char src[IPV4_STR_LEN], dst[IPV4_STR_LEN];

  /* Step 3 */
  if (ipv4_parse(e->payload, e->payload_len, snapped, &ip) != HDR_OK)
  {
    return set_desc(out, "malformed IPv4");
  }
  bool ok = fmt_ipv4(ip.src, src, sizeof src);
  ok &= fmt_ipv4(ip.dst, dst, sizeof dst);
  if (!ok) // GCOVR_EXCL_START: sized buffers
  {
    return false;
  } // GCOVR_EXCL_STOP

  /* Step 4 */
  if (!ipv4_cksum_ok(&ip))
  {
    return set_desc(out, "IPv4 %s > %s proto=%u bad-header-cksum", src, dst, (unsigned)ip.proto);
  }
  /* Step 5 */
  if (ipv4_is_fragment(&ip))
  {
    return set_desc(out, "IPv4 %s > %s proto=%u fragment", src, dst, (unsigned)ip.proto);
  }
  /* Step 6 */
  out->src = ip.src;
  out->dst = ip.dst;
  if (ip.proto == IPPROTO_NUM_TCP)
  {
    return decode_tcp(&ip, src, dst, out); /* step 7 */
  }
  if (ip.proto == IPPROTO_NUM_UDP)
  {
    return decode_udp(&ip, src, dst, out); /* step 8 */
  }
  return set_desc(out, "IPv4 %s > %s proto=%u", src, dst, (unsigned)ip.proto);
}

bool decode_frame(const uint8_t *p, size_t caplen, uint32_t origlen, frame_result *out)
{
  eth_hdr e;

  memset(out, 0, sizeof *out);
  /* Step 1 */
  if (eth_parse(p, caplen, &e) != HDR_OK)
  {
    return set_desc(out, "malformed Ethernet");
  }
  if (e.type == ETHERTYPE_ARP)
  {
    return decode_arp(&e, out); /* step 2 */
  }
  if (e.type == ETHERTYPE_IPV4)
  {
    return decode_ipv4(&e, caplen < (size_t)origlen, out);
  }
  return set_desc(out, "Ethernet type=0x%04x", (unsigned)e.type);
}

/* ---------------- Time ---------------- */

int64_t time_diff_usec(uint32_t sec, uint32_t usec, uint32_t sec0, uint32_t usec0)
{
  /* Both parts fit easily in int64_t: |seconds| < 2^32, times 10^6 < 2^52.
   * A negative microsecond part borrows from the seconds by plain addition. */
  int64_t dsec = (int64_t)sec - (int64_t)sec0;
  int64_t dusec = (int64_t)usec - (int64_t)usec0;
  return dsec * 1000000 + dusec;
}

bool fmt_reltime(int64_t usec, char *out, size_t outlen)
{
  /* Magnitude without negating INT64_MIN. */
  uint64_t mag = usec < 0 ? (uint64_t)(-(usec + 1)) + 1u : (uint64_t)usec;
  int n = snprintf(out, outlen, "%s%" PRIu64 ".%06" PRIu64, usec < 0 ? "-" : "",
                   mag / 1000000u, mag % 1000000u);
  if (n < 0) // GCOVR_EXCL_START
  {
    return false; // snprintf failed
  } // GCOVR_EXCL_STOP
  return (size_t)n < outlen;
}

/* ---------------- Flow table ---------------- */

#define FLOW_TABLE_FIRST_CAP 8u

/* One endpoint as a single number, so a direction is two comparisons. */
static uint64_t endpoint(uint32_t ip, uint16_t port)
{
  return ((uint64_t)ip << 16) | port;
}

void flow_table_init(flow_table *t)
{
  t->v = NULL;
  t->n = 0;
  t->cap = 0;
}

bool flow_table_add(flow_table *t, const frame_result *fr, uint32_t origlen)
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
      f->packets++;
      f->bytes += origlen;
      return true;
    }
  }

  if (t->n == t->cap)
  {
    size_t ncap = t->cap == 0 ? FLOW_TABLE_FIRST_CAP : t->cap * 2u;
    if (ncap < t->cap || ncap > SIZE_MAX / sizeof *t->v) // GCOVR_EXCL_START: needs 2^60 flows
    {
      return false;
    } // GCOVR_EXCL_STOP
    flow *nv = realloc(t->v, ncap * sizeof *t->v);
    if (nv == NULL) // GCOVR_EXCL_START: library call failure
    {
      return false;
    } // GCOVR_EXCL_STOP
    t->v = nv;
    t->cap = ncap;
  }

  flow *f = &t->v[t->n++];
  f->proto = fr->proto;
  f->a_ip = fr->src;
  f->a_port = fr->sport;
  f->b_ip = fr->dst;
  f->b_port = fr->dport;
  f->packets = 1;
  f->bytes = origlen;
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
    bool ok = fmt_ipv4(f->a_ip, a, sizeof a);
    ok &= fmt_ipv4(f->b_ip, b, sizeof b);
    if (!ok) // GCOVR_EXCL_START: sized buffers
    {
      return false;
    } // GCOVR_EXCL_STOP
    if (fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
                f->proto == IPPROTO_NUM_TCP ? "TCP" : "UDP", a, (unsigned)f->a_port, b,
                (unsigned)f->b_port, f->packets, f->bytes) < 0)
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

int run_report(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err)
{
  pcap_reader r;
  pcap_record rec;
  flow_table flows;
  int rc = EXIT_OK;
  uint32_t sec0 = 0, usec0 = 0;

  flow_table_init(&flows);

  pcap_status s = pcap_open(&r, buf, len);
  if (s == PCAP_OK)
  {
    while ((s = pcap_next(&r, &rec)) == PCAP_OK)
    {
      frame_result fr;
      char when[32];

      if (r.frame == 1)
      {
        sec0 = rec.ts_sec;
        usec0 = rec.ts_usec;
      }
      bool ok = decode_frame(rec.data, rec.caplen, rec.origlen, &fr);
      ok &= fmt_reltime(time_diff_usec(rec.ts_sec, rec.ts_usec, sec0, usec0), when, sizeof when);
      if (!ok) // GCOVR_EXCL_START: sized buffers; only snprintf can fail
      {
        complain(err, "internal error formatting a frame");
        rc = EXIT_BAD_FILE;
        goto done;
      } // GCOVR_EXCL_STOP

      if (!summary_only && fprintf(out, "%" PRIu64 " %s %s\n", r.frame, when, fr.desc) < 0)
      {
        complain(err, "error writing output");
        rc = EXIT_BAD_FILE;
        goto done;
      }
      if (fr.is_flow)
      {
        if (!flow_table_add(&flows, &fr, rec.origlen)) // GCOVR_EXCL_START: realloc failure
        {
          complain(err, "out of memory");
          rc = EXIT_BAD_FILE;
          goto done;
        } // GCOVR_EXCL_STOP
      }
    }
  }

  if (s != PCAP_END)
  {
    char msg[128];
    (void)pcap_error_message(&r, s, msg, sizeof msg); /* a cut message is still useful */
    complain(err, msg);
    rc = EXIT_BAD_FILE;
    goto done;
  }

  if ((!summary_only && fputc('\n', out) == EOF) || !flow_table_print(&flows, out) ||
      fflush(out) == EOF)
  {
    complain(err, "error writing output");
    rc = EXIT_BAD_FILE;
  }

done:
  flow_table_free(&flows);
  return rc;
}
