CFLAGS= -Wall

all: chal-resp olmhash pwd_cracker

chal-resp: src/chal-resp.c olmdb.o
	gcc $(CFLAGS) -o target/$@ target/olmdb.o src/$@.c

clean:
	rm -f target/*

olmhash: src/olmhash.c olmdb.o
	gcc $(CFLAGS) -o target/$@ target/olmdb.o src/$@.c

olmdb.o: src/olmdb.c
	gcc $(CFLAGS) -o target/olmdb.o -c src/olmdb.c

pwd_cracker: src/pwd_cracker.c olmdb.o
	gcc $(CFLAGS) -o target/$@ target/olmdb.o src/$@.c
