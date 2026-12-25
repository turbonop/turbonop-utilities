// SPDX-License-Identifier: Apache-2.0
// Of libwords.a. With -DLATER, a later version of it: the same names, and
// another function's code.

int words_limit = 4096;

unsigned words_hash(const char *text) {
#ifdef LATER
  unsigned hash = 5381;
  while (*text) hash = hash * 33 ^ (unsigned char)*text++;
  return hash % (unsigned)words_limit;
#else
  unsigned hash = 2166136261u;
  while (*text) hash = (hash ^ (unsigned char)*text++) * 16777619u;
  return hash;
#endif
}
