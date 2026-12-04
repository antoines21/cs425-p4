#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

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
  return UNITY_END();
}
