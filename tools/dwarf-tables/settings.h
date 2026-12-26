#ifndef SETTINGS_H
#define SETTINGS_H
/* What the two versions define: one macro changed, one gone, one new. */
#ifdef LATER
#define LIMIT 8
#define ADDED
#else
#define LIMIT 4
#define REMOVED(a, b) ((a) + (b))
#endif
#define SCALED(x) ((x) * LIMIT)
#define SAME "same"
#endif
