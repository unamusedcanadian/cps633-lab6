#ifndef olmdb

#ifndef stdio
#include <stdio.h>
#endif

#ifndef olmhash
#include "olmhash.h"
#endif

/*
* Search db for uid equal to input. If the uid is found,
* the password will be read to a string, and the
* file descriptor set to the start of the string in the
* stream. If the uid is not found, nullptr will be returned
* and the file descriptor will be set to the start.
*
* Calling function must free the result.
*/

char* read_db(FILE* db, const char* uid);

/*
* Capitalises all characters in the password,
* then encrypts the whole thing. Assumes
* password is valid.
*/

void E(char* pwd);
void encrypt_pwd(char* pwd);

/*
* Removes newlines, makes sure minimum length is met.
* 0 on successful validation, 1 on failure.
*/

int validate_uid(char* in);

/*
* Removes newlines, makes sure alphanum requirements are met.
* 0 on successful validation, 1 on failure.
*/

int validate_pwd(char* in);

void get_pwd(char* pwd);
void get_uid(char* uid);

#endif
