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

/* ======================================================================
 * Starter code
 * ====================================================================== */

void test_get_greeting(void) {
  char *greeting = get_greeting("Alice");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, Alice!", greeting);
  free(greeting); // Free the allocated memory for the greeting

  greeting = get_greeting(NULL);
  TEST_ASSERT_NULL(greeting);

  greeting = get_greeting("");
  TEST_ASSERT_NOT_NULL(greeting);
  TEST_ASSERT_EQUAL_STRING("Hello, !", greeting);
  free(greeting);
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

  char msg[128];
  TEST_ASSERT_TRUE(pcap_error_message(&r, s, msg, sizeof msg));
  TEST_ASSERT_EQUAL_STRING("record data runs past the end of the file at frame 3", msg);
}

void test_error_message_file_header_has_no_frame(void)
{
  pcap_reader r;
  char msg[128];
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_FILE_HDR, pcap_open(&r, LE_HDR, 7));
  TEST_ASSERT_TRUE(pcap_error_message(&r, PCAP_ERR_SHORT_FILE_HDR, msg, sizeof msg));
  TEST_ASSERT_EQUAL_STRING("file is shorter than the 24 byte pcap file header", msg);
}

void test_error_message_too_small_buffer(void)
{
  pcap_reader r;
  char msg[8];
  TEST_ASSERT_EQUAL(PCAP_ERR_BAD_MAGIC, pcap_open(&r, (const uint8_t *)"not a pcap file at all!!", 24));
  TEST_ASSERT_FALSE(pcap_error_message(&r, PCAP_ERR_BAD_MAGIC, msg, sizeof msg));
  TEST_ASSERT_EQUAL_STRING("not a p", msg); /* truncated but terminated */
  r.frame = 12;
  TEST_ASSERT_FALSE(pcap_error_message(&r, PCAP_ERR_SHORT_REC_HDR, msg, sizeof msg));
  TEST_ASSERT_FALSE(pcap_error_message(&r, PCAP_ERR_SHORT_REC_HDR, NULL, 0));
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
  char s[MAC_STR_LEN];
  TEST_ASSERT_TRUE(fmt_mac(ROUTER_MAC, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:6f", s);
  const uint8_t bc[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_TRUE(fmt_mac(bc, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("ff:ff:ff:ff:ff:ff", s); /* lowercase */
  TEST_ASSERT_FALSE(fmt_mac(bc, s, MAC_STR_LEN - 1));
}

void test_fmt_ipv4(void)
{
  char s[IPV4_STR_LEN];
  TEST_ASSERT_TRUE(fmt_ipv4(IP_LAPTOP, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("68.85.2.101", s);
  TEST_ASSERT_TRUE(fmt_ipv4(0, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", s);
  TEST_ASSERT_TRUE(fmt_ipv4(0xffffffffu, s, sizeof s));
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", s);
  TEST_ASSERT_FALSE(fmt_ipv4(0xffffffffu, s, IPV4_STR_LEN - 1));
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
  char s[TCP_FLAGS_STR_LEN];
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    TEST_ASSERT_TRUE(fmt_tcp_flags(cases[i].flags, s, sizeof s));
    TEST_ASSERT_EQUAL_STRING(cases[i].want, s);
  }
  TEST_ASSERT_FALSE(fmt_tcp_flags(0xff, s, TCP_FLAGS_STR_LEN - 1));
  TEST_ASSERT_FALSE(fmt_tcp_flags(0, s, 4));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_get_greeting);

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
  RUN_TEST(test_error_message_too_small_buffer);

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
  return UNITY_END();
}
