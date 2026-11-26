#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <fcntl.h>

// Safe to change at any time
#define MAX_ATTEMPTS 4
#define UID_MIN 4

// Changing these will break the database
#define UID_MAX 31
#define PASS_LEN 12
const char* DATABASE = "target/olmdb";

/*
* Search db for uid equal to input. If the uid is found,
* the password will be read to a string, and the
* file descriptor set to the start of the string in the
* stream. If the uid is not found, nullptr will be returned
* and the file descriptor will be set to the start.
*
* Calling function must free the result.
*/

static char* read_db(FILE* db, const char* uid) {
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
                  // Set the file descriptor to be on the start of the password
                  fseek(db, -PASS_LEN, SEEK_CUR);
                  return enc_pwd;
            }

            break;

      }

      if (ferror(db)) {
            fprintf(stderr, "ERROR: Cannot read database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }

      // Lets us know that the user does not exist
      rewind(db);
      return nullptr;
}

/*
* Used to update the password. Assumes file descriptor is pointed
* at the correct position in the stream.
*/

static void write_db(FILE* db, const char* pwd) {
      if (fwrite(pwd, sizeof(char), PASS_LEN, db) == 0) {
            fprintf(stderr, "ERROR: Cannot write database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }
}

/*
* Appends the new UID and password to the database.
* Makes no assumptions about file descriptor position.
*/

static void append_db(FILE* db, const char* uid, const char* pwd) {
      char concat[UID_MAX + PASS_LEN + 1] = {0};

      fseek(db, 0, SEEK_END);

      memcpy(concat, uid, UID_MAX);
      memcpy(concat + UID_MAX, pwd, PASS_LEN);

      if (fwrite(concat, sizeof(char), UID_MAX + PASS_LEN, db) == 0) {
            fprintf(stderr, "ERROR: Cannot write database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }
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

static void encrypt_pwd(char* pwd) {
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

static int validate_uid(char* in) {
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

static int validate_pwd(char* in) {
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

static void get_pwd(char* pwd) {
      do {
            printf("Please enter your password: ");
            memset(pwd, 0, PASS_LEN + 1);
            fgets(pwd, PASS_LEN + 1, stdin);
      } while (validate_pwd(pwd));
}

static void login_user(FILE* db, const char* db_pwd) {
      char pwd[PASS_LEN + 1] = {0};

      for (int i = 0; i < MAX_ATTEMPTS; i++) {
            get_pwd(pwd);
            encrypt_pwd(pwd);

            if (memcmp(pwd, db_pwd, PASS_LEN + 1) == 0) {
                  printf("Password change request accepted.\n");

                  get_pwd(pwd);
                  encrypt_pwd(pwd);

                  /*
                  * It is very important that the file descriptor "db" is set
                  * to the correct position in the stream to write the password
                  * to. Currently, read_db does this for us, but that setup
                  * is fragile and can be broken during extension of the program.
                  */

                  write_db(db, pwd);

                  return;
            }

            if (i + 1 < MAX_ATTEMPTS) {
                  printf("Password incorrect.\n");
            }
      }

      printf("You have used too many incorrect passwords. Terminal lockout.\n");
      return;
}

static void create_user(FILE* db, const char* uid) {
      char pwd[PASS_LEN + 1] = {0};

      printf("User %s not found. Creating user...\nPlease enter a password: ", uid);

      get_pwd(pwd);
      encrypt_pwd(pwd);

      append_db(db, uid, pwd);

      printf("User %s created. Please restart to log in.\n", uid);
}

int main(void) {
      FILE* db = nullptr;
      char* db_pwd = nullptr;
      char uid[UID_MAX + 1] = {0};

      // For some reason, fopen doesn't have a mode that opens the file
      // in read/write while also creating the file if it doesn't exist.
      int fd = open(DATABASE, O_RDWR | O_CREAT);

      // Associate the fd with a stream
      if (nullptr == (db = fdopen(fd, "r+"))) {
            fprintf(stderr, "ERROR: Cannot read/create database at %s\n", DATABASE);
            return EXIT_FAILURE;
      }


      do {
            printf("Please enter a UID: ");
            memset(uid, 0, UID_MAX + 1);
            fgets(uid, UID_MAX + 1, stdin);
      } while (validate_uid(uid));

      if (nullptr == (db_pwd = read_db(db, uid))) {
            create_user(db, uid);
      }
      else {
            login_user(db, db_pwd);

            free(db_pwd);
            db_pwd = nullptr;
      }

      fclose(db);

      return 0;
}
