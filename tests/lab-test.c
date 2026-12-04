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
