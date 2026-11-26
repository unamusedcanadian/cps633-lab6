#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <fcntl.h>

#define MAX_ATTEMPTS 4
#define UID_MIN 4 
#define UID_MAX 31
#define PASS_LEN 12

#define START(X) (in[X] & 0x80)
#define MID(X) ((in[X] << 7) & 0x80)
#define END(X) (((in[X] >> 1) & 0x7F) ^ (in[X] & 0x7F))

const char* DATABASE = "target/olmdb";

// Search db for uid equal to input.
// When successful, db will be set to the beginning of the password.
static char* read_db(FILE* db, const char* uid) {
      rewind(db);

      char db_uid[UID_MAX + 1] = {0};

      /*
      * Because of the way I have set up the database,
      * I can guarantee that if a UID exists, so does
      * the password. Therefore, I can skip the 
      * password blocks when I go to the next UID.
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
                  // Set the file descriptor to be 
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
      return nullptr;
}

static void write_db(FILE* db, const char* pwd) {
      if (fwrite(pwd, sizeof(char), PASS_LEN, db) == 0) {
            fprintf(stderr, "ERROR: Cannot write database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }
}

static void append_db(FILE* db, const char* uid, const char* pwd) {
      char concat[UID_MAX + PASS_LEN + 1] = {0};
      
      memcpy(concat, uid, UID_MAX); 
      memcpy(concat + UID_MAX, pwd, PASS_LEN);

      fseek(db, 0, SEEK_END);

      if (fwrite(concat, sizeof(char), UID_MAX + PASS_LEN, db) == 0) {
            fprintf(stderr, "ERROR: Cannot write database at %s\n", DATABASE);
            exit(EXIT_FAILURE);
      }
}

static void E(char* pwd) {
      char in[4] = {0};
      memcpy(in, pwd, 4 * sizeof(char));

      pwd[0] = START(0) ^ END(0);
      pwd[1] = (START(1) ^ MID(0)) ^ END(1);
      pwd[2] = (START(2) ^ MID(1)) ^ END(2);
      pwd[3] = (START(3) ^ MID(2)) ^ END(3);
}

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
      if (strlen(in) < UID_MIN) {
            printf("UID must be at least 4 characters long.\n"); 
            return 1;
      }

      for (int i = 0; i < UID_MAX; i++) {
            if (in[i] == '\n') {
                  in[i] = '\0';
            }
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
                  printf("Password must only contain alphanumeric values.\nPlease try again: ");
                  return 1;
            }
      }

      return 0;
}

static void get_pwd(char* pwd) {
      do {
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
                  printf("Login successful.\nPlease enter your new password: ");

                  get_pwd(pwd);
                  encrypt_pwd(pwd);

                  write_db(db, pwd);

                  return;
            }

            if (i + 1 < MAX_ATTEMPTS) {
                  printf("Password incorrect.\nPlease try again: ");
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

      int fd = open(DATABASE, O_RDWR | O_CREAT);
      if (nullptr == (db = fdopen(fd, "r+"))) {
            fprintf(stderr, "ERROR: Cannot read/create database at %s\n", DATABASE);
            return EXIT_FAILURE;
      }

      printf("Please enter a UID: ");

      do {
            memset(uid, 0, UID_MAX + 1);
            fgets(uid, UID_MAX + 1, stdin);  
      } while (validate_uid(uid));

      if (nullptr == (db_pwd = read_db(db, uid))) {
            create_user(db, uid);
      }
      else {
            printf("Please enter the password for user %s: ", uid);
            login_user(db, db_pwd);

            free(db_pwd);
            db_pwd = nullptr;
      }

      fclose(db);

      return 0;
}
