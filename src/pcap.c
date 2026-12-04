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
