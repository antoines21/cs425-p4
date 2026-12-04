/*
 * Command line, reading the file into memory, and handing it to layer 3.
 */
#define _POSIX_C_SOURCE 200809L /* getopt with -std=c11 */

#include "lab.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static const char USAGE[] =
  "Usage: myapp [-s] <capture>\n"
  "\n"
  "  -s         print only the flow summary\n"
  "  <capture>  a pcap file of Ethernet frames\n";

/* Print "myapp: <message>" on stderr. If stderr itself fails there is
 * nowhere left to report it, so that result is deliberately ignored. */
__attribute__((format(printf, 1, 2)))
static void complain(const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  (void)fputs("myapp: ", stderr);
  (void)vfprintf(stderr, fmt, ap);
  (void)fputc('\n', stderr);
  va_end(ap);
}

/* Read all of path into a malloc'd buffer. On failure print why and return false. */
static bool read_file(const char *path, uint8_t **out, size_t *outlen)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    complain("cannot open %s: %s", path, strerror(errno));
    return false;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  size_t cap = 0;
  bool ok = true;

  for (;;)
  {
    if (len == cap)
    {
      size_t ncap = cap == 0 ? (size_t)65536 : cap * 2;
      if (ncap < cap)
      {
        complain("%s is too large", path);
        ok = false;
        break;
      }
      uint8_t *nb = realloc(buf, ncap);
      if (nb == NULL)
      {
        complain("out of memory reading %s", path);
        ok = false;
        break;
      }
      buf = nb;
      cap = ncap;
    }
    size_t n = fread(buf + len, 1, cap - len, f);
    len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        complain("cannot read %s: %s", path, strerror(errno));
        ok = false;
      }
      break; /* end of file or error */
    }
  }

  if (fclose(f) != 0 && ok)
  {
    complain("cannot close %s: %s", path, strerror(errno));
    ok = false;
  }
  if (!ok)
  {
    free(buf);
    return false;
  }
  /* Shrink to exactly the file's size, so a read past the end of the
   * capture is outside the allocation, where AddressSanitizer and valgrind
   * report it, instead of landing silently in unused capacity. If shrinking
   * fails the larger buffer is still valid. */
  if (len > 0 && len < cap)
  {
    uint8_t *nb = realloc(buf, len);
    if (nb != NULL)
    {
      buf = nb;
    }
  }
  *out = buf;
  *outlen = len;
  return true;
}

int main(int argc, char *argv[])
{
  if (argc <= 1)
  {
    /* What `make leak` runs: a clean, successful path. */
    if (fputs(USAGE, stdout) == EOF || fflush(stdout) == EOF)
    {
      return EXIT_BAD_FILE;
    }
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  opterr = 0; /* we print the usage ourselves */
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      (void)fputs(USAGE, stderr);
      return EXIT_USAGE;
    }
  }
  if (argc - optind != 1)
  {
    (void)fputs(USAGE, stderr);
    return EXIT_USAGE;
  }

  uint8_t *buf = NULL;
  size_t len = 0;
  if (!read_file(argv[optind], &buf, &len))
  {
    return EXIT_BAD_FILE;
  }
  int rc = run_report(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}
