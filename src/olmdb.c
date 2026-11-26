#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "olmhash.h"

/*
* Search db for uid equal to input. If the uid is found,
* the password will be read to a string, and the
* file descriptor set to the start of the string in the
* stream. If the uid is not found, nullptr will be returned
* and the file descriptor will be set to the start.
*
* Calling function must free the result.
*/

char* read_db(FILE* db, const char* uid) {
      char db_uid[UID_MAX + 1] = {0};

      rewind(db);

      /*
      * Because of the way I have set up the database,
      * all UIDs and passwords take up set amounts of
      * memory, making reading/skipping them trivial.
      */

      while (fread(db_uid, sizeof(char), UID_MAX, db) != 0) {
            if (memcmp(uid, db_uid, UID_MAX + 1) != 0) {
                  // If this throws an error, fread (likely) will too.
                  fseek(db, sizeof(char) * PASS_LEN, SEEK_CUR);
                  continue;
            }

            char* enc_pwd = (char*)calloc(PASS_LEN + 1, sizeof(char));

            if (nullptr == enc_pwd) {
                  fprintf(stderr, "ERROR: Cannot allocate memory.\n");
                  exit(EXIT_FAILURE);
            }

            if (fread(enc_pwd, sizeof(char), PASS_LEN, db) != 0) {
                  // Set the file descriptor to be at the start of the password
                  fseek(db, -PASS_LEN, SEEK_CUR);
                  return enc_pwd;
            }

            // If fread doesn't work
            break;

      }

      if (ferror(db)) {
            fprintf(stderr, "ERROR: Cannot read database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }

      // Lets us know that the user does not exist (but we didn't error)
      rewind(db);
      return nullptr;
}

/*
* Encrypts 4 characters of a string in-place.
*/

static void E(char* pwd) {
#define START(X) (in[X] & 0x80)
#define MID(X) ((in[X] << 7) & 0x80)
#define END(X) (((in[X] >> 1) & 0x7F) ^ (in[X] & 0x7F))

      char in[4] = {0};
      memcpy(in, pwd, 4 * sizeof(char));

      pwd[0] = START(0) ^ END(0);
      pwd[1] = (START(1) ^ MID(0)) ^ END(1);
      pwd[2] = (START(2) ^ MID(1)) ^ END(2);
      pwd[3] = (START(3) ^ MID(2)) ^ END(3);

#undef START
#undef MID
#undef END
}

/*
* Capitalises all characters in the password,
* then encrypts the whole thing. Assumes
* password is valid.
*/

void encrypt_pwd(char* pwd) {
      for (int i = 0; i < PASS_LEN; i++) {
            if (char upper = toupper(pwd[i])) {
                  pwd[i] = upper;
            }
            else if (pwd[i] == '\n') {
                  pwd[i] = '\0';
            }
      }

      // NOTE: doesn't ensure that pwd is alligned to 4 bytes.
      // Will likely segfault if PASS_LEN isn't divisible by 4.
      for (int i = 0; i < PASS_LEN; i += 4) {
            E(pwd + i);
      }
}

/*
* Removes newlines, makes sure minimum length is met.
* 0 on successful validation, 1 on failure.
*/

int validate_uid(char* in) {
      for (int i = 0; i < UID_MAX; i++) {
            if (in[i] == '\n') {
                  in[i] = '\0';
            }
      }

      if (strlen(in) < UID_MIN) {
            printf("UID must be at least 4 characters long.\n");
            return 1;
      }

      return 0;
}

/*
* Removes newlines, makes sure alphanum requirements are met.
* 0 on successful validation, 1 on failure.
*/

int validate_pwd(char* in) {
      for (int i = 0; i < PASS_LEN; i++) {
            if (in[i] == '\n') {
                  in[i] = '\0';
            }
            else if (!isalnum(in[i])
                        && (in[i] != '\0')) {
                  printf("Password must only contain alphanumeric values.\n");
                  return 1;
            }
      }

      return 0;
}

void get_pwd(char* pwd) {
      do {
            printf("Please enter your password: ");
            memset(pwd, 0, PASS_LEN + 1);
            fgets(pwd, PASS_LEN + 1, stdin);
      } while (validate_pwd(pwd));
}

void get_uid(char* uid) {
      do {
            printf("Please enter a UID: ");
            memset(uid, 0, UID_MAX + 1);
            fgets(uid, UID_MAX + 1, stdin);
      } while (validate_uid(uid));
}
