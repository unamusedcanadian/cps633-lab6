#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "olmdb.h"

#define OUTPUT "target/rainbow_table.txt"

static char orig_str[10] = {'0', '0', '0', '0', ' ', '0', '0', '0', '0', '\n'};

// Increment the former half of the string
static int increment_str(int index) {
      const char elem = orig_str[index];
      
      switch (elem) {
            case '9':
                  orig_str[index] = 'A';
                  return 1;
            case 'Z':
                  orig_str[index] = '0';
                  if (index > 0) {
                        return increment_str(index - 1);
                  }
                  else {
                        return 0;
                  }
                  break;
            case '0' ... '8':
            case 'A' ... 'Y':
                  orig_str[index] += 1;
                  return 1;
            default:
                  printf("how did we get here?\n");
                  return 0;
      }
}

int main() {
      FILE* table = nullptr;
      char* enc_str = orig_str + 5; // Pointer to latter half of the string

      if (nullptr == (table = fopen(OUTPUT, "w"))) {
            fprintf(stderr, "ERROR: Could not write to file %s\n", OUTPUT);
            return 1;
      }

      do {
            // Copy the former half of the string to the latter half
            memmove(enc_str, orig_str, 4 * sizeof(char)); 

            // Encryption is done in-place
            E(enc_str);

            // Write the original string plus the in-place encrypted string to
            // our output file
            fwrite(orig_str, sizeof(char), 10, table);
      } while (increment_str(3));

      fclose(table);
      return 0;
}
