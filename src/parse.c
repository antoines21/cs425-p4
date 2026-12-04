/*
 * Layer 2: header parsers, the Internet checksum, and formatting.
 * No I/O and no allocation. Every parser is bounded by its length argument.
 */
#include "lab.h"

#include <string.h>

/* ---------------- Ethernet ---------------- */

hdr_status eth_parse(const uint8_t *p, size_t len, eth_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < ETH_HDR_LEN)
  {
    return HDR_SHORT;
  }
  memcpy(out->dst, p, 6);
  memcpy(out->src, p + 6, 6);
  out->type = get_u16(p + 12, ORDER_BE);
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
  out->htype = get_u16(p, ORDER_BE);
  out->ptype = get_u16(p + 2, ORDER_BE);
  out->hlen = p[4];
  out->plen = p[5];
  if (out->htype != 1u || out->ptype != ETHERTYPE_IPV4 || out->hlen != 6u || out->plen != 4u)
  {
    return HDR_ARP_NOT_ETH_IPV4;
  }
  out->op = get_u16(p + 6, ORDER_BE);
  memcpy(out->sha, p + 8, 6);
  out->spa = get_u32(p + 14, ORDER_BE);
  memcpy(out->tha, p + 18, 6);
  out->tpa = get_u32(p + 24, ORDER_BE);
  return HDR_OK;
}

/* ---------------- IPv4 ---------------- */

hdr_status ipv4_parse(const uint8_t *p, size_t len, bool snapped, ipv4_hdr *out)
{
  memset(out, 0, sizeof *out);
  if (len < IPV4_MIN_HDR_LEN)
  {
    return HDR_SHORT;
  }
  out->version = (uint8_t)(p[0] >> 4);
  out->ihl = (uint8_t)(p[0] & 0x0fu);
  if (out->version != 4u)
  {
    return HDR_IP_BAD_VERSION;
  }
  if (out->ihl < 5u)
  {
    return HDR_IP_BAD_IHL;
  }
  size_t hdr_len = (size_t)out->ihl * 4u;
  if (hdr_len > len)
  {
    return HDR_IP_IHL_PAST_CAPTURE;
  }
  out->total_len = get_u16(p + 2, ORDER_BE);
  if ((size_t)out->total_len < hdr_len)
  {
    return HDR_IP_TOTLEN_LT_HDR;
  }
  if ((size_t)out->total_len > len && !snapped)
  {
    return HDR_IP_TOTLEN_PAST_CAPTURE;
  }

  out->tos = p[1];
  out->id = get_u16(p + 4, ORDER_BE);
  uint16_t ff = get_u16(p + 6, ORDER_BE);
  out->df = (ff & 0x4000u) != 0;
  out->mf = (ff & 0x2000u) != 0;
  out->frag_off = (uint16_t)(ff & 0x1fffu);
  out->ttl = p[8];
  out->proto = p[9];
  out->cksum = get_u16(p + 10, ORDER_BE);
  out->src = get_u32(p + 12, ORDER_BE);
  out->dst = get_u32(p + 16, ORDER_BE);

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
  out->doff = (uint8_t)(p[12] >> 4);
  if (out->doff < 5u)
  {
    return HDR_TCP_BAD_DOFF;
  }
  size_t hdr_len = (size_t)out->doff * 4u;
  if (hdr_len > len)
  {
    return HDR_TCP_DOFF_PAST_CAPTURE;
  }
  out->sport = get_u16(p, ORDER_BE);
  out->dport = get_u16(p + 2, ORDER_BE);
  out->seq = get_u32(p + 4, ORDER_BE);
  out->ack = get_u32(p + 8, ORDER_BE);
  out->flags = p[13];
  out->win = get_u16(p + 14, ORDER_BE);
  out->cksum = get_u16(p + 16, ORDER_BE);
  out->urg = get_u16(p + 18, ORDER_BE);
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
  out->len = get_u16(p + 4, ORDER_BE);
  if (out->len < UDP_HDR_LEN)
  {
    return HDR_UDP_BAD_LEN;
  }
  if ((size_t)out->len > ip_payload_len)
  {
    return HDR_UDP_LEN_PAST_PAYLOAD;
  }
  out->sport = get_u16(p, ORDER_BE);
  out->dport = get_u16(p + 2, ORDER_BE);
  out->cksum = get_u16(p + 6, ORDER_BE);
  return HDR_OK;
}

/* ---------------- Internet checksum ---------------- */

/* Fold once if the top bit is set, so adding another 16-bit word cannot wrap.
 * Folding does not change the ones' complement sum. */
static uint32_t csum_keep_small(uint32_t acc)
{
  if (acc & 0x80000000u)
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

/* Sum of the 12 byte pseudo header: source, destination, zero, protocol, length. */
static uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, size_t seg_len)
{
  uint8_t ph[12];
  ph[0] = (uint8_t)(src >> 24);
  ph[1] = (uint8_t)(src >> 16);
  ph[2] = (uint8_t)(src >> 8);
  ph[3] = (uint8_t)src;
  ph[4] = (uint8_t)(dst >> 24);
  ph[5] = (uint8_t)(dst >> 16);
  ph[6] = (uint8_t)(dst >> 8);
  ph[7] = (uint8_t)dst;
  ph[8] = 0;
  ph[9] = proto;
  /* An IPv4 segment length always fits in 16 bits (total length is 16 bits). */
  ph[10] = (uint8_t)(seg_len >> 8);
  ph[11] = (uint8_t)seg_len;
  return csum_add(0, ph, sizeof ph);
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
  if (get_u16(seg + 6, ORDER_BE) == 0)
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

const char *fmt_mac(const uint8_t mac[static 6], char out[static MAC_STR_LEN])
{
  static const char hex[] = "0123456789abcdef";
  size_t k = 0;
  for (size_t i = 0; i < 6; i++)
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
