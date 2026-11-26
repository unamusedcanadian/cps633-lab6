#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#include "olmhash.h"
#include "olmdb.h"

int main() {
      FILE* db = nullptr;
      char* db_pwd = nullptr;
      char uid[UID_MAX + 1] = {0};
      uint8_t pwd[PASS_LEN + 1] = {0};
      uint32_t xor_val;

      freopen(nullptr, "rb", stdin);

      srandom(time(nullptr)); // Note: this does an implicit type conversion

      xor_val = (random() & 0xFFFFFFFF);

      if (nullptr == (db = fopen(DATABASE, "r"))) {
            fprintf(stderr, "ERROR: Cannot read database at %s", DATABASE);
            return EXIT_FAILURE;
      }

      get_uid(uid);

      if (nullptr == (db_pwd = read_db(db, uid))) {
            printf("We could not find your UID in our database.\n");
            fclose(db);
            return EXIT_FAILURE;
      }

      printf("Please XOR your encrypted password with this value: 0x%08lx\n\n", 
                  (unsigned long)xor_val);

      /*
      * C sucks at reading UTF-8 characters, which we sadly need
      * to input in order to communicate the proper bit values
      * depending on the password. I tried a lot of things, including
      * fread(), read(), and freopen()-ing stdin in binary mode. All
      * of them would still cause C to read the (single byte) unicode
      * as two bytes (eg: "úþ" as 0xC3BAC3BE instead of 0xFAFE).
      *
      * Gave up on trying to fix it, just went with this instead.
      */

      // Pretend that this is being done outside this program
      for (int i = 0; i < PASS_LEN; i += 4) {
            pwd[i] = db_pwd[i] ^ (xor_val & 0xFF);
            pwd[i + 1] = db_pwd[i + 1] ^ ((xor_val >> 8) & 0xFF);
            pwd[i + 2] = db_pwd[i + 2] ^ ((xor_val >> 16) & 0xFF);
            pwd[i + 3] = db_pwd[i + 3] ^ ((xor_val >> 24) & 0xFF);
      }     

      printf("Encrypted Password:\n0x");
      for (int i = 0; i < PASS_LEN; i++) {
            printf("%02x", (unsigned char)db_pwd[i]);
      }
      printf("\n");

      printf("XORed Encrypted Password:\n0x");
      for (int i = 0; i < PASS_LEN; i++) {
            printf("%02x", (unsigned char)pwd[i]);
      }
      printf("\n");
      // Pretend over

      /*
      * To emulate the feeling of actually putting in the password.
      * In a real scenario, I would be calling some version of 
      * get_pwd(pwd) instead of this spoof.
      */

      printf("\nPress ENTER to continue...\n");
      char junk[2] = {0};
      fgets(junk, 2, stdin);

      // XORs the "given" password with 0 getting LSD, 4 getting MSD
      for (int i = 0; i < PASS_LEN; i += 4) {
            pwd[i] ^= xor_val & 0xFF;
            pwd[i + 1] ^= (xor_val >> 8) & 0xFF;
            pwd[i + 2] ^= (xor_val >> 16) & 0xFF;
            pwd[i + 3] ^= (xor_val >> 24) & 0xFF;
      }

      if (memcmp(pwd, db_pwd, PASS_LEN) == 0) {
            // printf("You have successfully verified your password.\n");
            printf("access granted.");
            printf("\n");
      }
      else {
            // printf("You failed the verification. Please try again.\n");
            printf("access denied.");
            printf("\n");
      }

      free(db_pwd);
      db_pwd = nullptr;

      fclose(db);
      db = nullptr;

      return 0;
}
