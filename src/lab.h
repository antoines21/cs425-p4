#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** * @brief Returns a greeting message.
 *
 * Starter-code function, kept until main.c is rewritten in layer 3.
 * The string is allocated with malloc and should be freed by the caller.
 * @param name The name to include in the greeting.
 * @return A greeting string.
 */
char* get_greeting(const char* restrict name);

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

/**
 * @brief Write the full error message for main to print, e.g.
 * "record data runs past the end of the file at frame 13".
 *
 * The frame is taken from r->frame and left out when it is 0
 * (an error in the file header).
 *
 * @param r the reader that returned s
 * @param s the status
 * @param out destination
 * @param outlen size of out
 * @return true if the whole message fit in out
 */
bool pcap_error_message(const pcap_reader *r, pcap_status s, char *out, size_t outlen);

#endif // LAB_H
