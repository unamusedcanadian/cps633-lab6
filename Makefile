CFLAGS= -Wall

all: olmhash

check: olmhash
	target/olmhash

olmhash: src/olmhash.c
	gcc $(CFLAGS) src/$@.c -o target/$@ 

