CFLAGS= -Wall

all: chal-resp olmhash

chal-resp: src/chal-resp.c olmdb.o
	gcc $(CFLAGS) -o target/chal-resp target/olmdb.o src/chal-resp.c

clean:
	rm -f target/*

olmhash: src/olmhash.c olmdb.o
	gcc $(CFLAGS) -o target/olmhash target/olmdb.o src/olmhash.c

olmdb.o: src/olmdb.c
	gcc $(CFLAGS) -o target/olmdb.o -c src/olmdb.c
