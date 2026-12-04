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
