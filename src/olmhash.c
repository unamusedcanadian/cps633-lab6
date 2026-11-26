#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#include "olmhash.h"
#include "olmdb.h"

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

      get_uid(uid); 

      if (nullptr == (db_pwd = read_db(db, uid))) {
            create_user(db, uid);
      }
      else {
            login_user(db, db_pwd);

            free(db_pwd);
            db_pwd = nullptr;
      }

      fclose(db);
      db = nullptr;

      return 0;
}
