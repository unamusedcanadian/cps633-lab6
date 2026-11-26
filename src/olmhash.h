#ifndef olmhash

#ifndef stdio
#include <stdio.h>
#endif

// Safe to change at any time
#define MAX_ATTEMPTS 4
#define UID_MIN 4

// Changing these will break existing databases
#define UID_MAX 31
#define PASS_LEN 12
#define DATABASE "target/olmdb"

#endif
