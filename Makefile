CC      = gcc
CFLAGS  = -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2
TARGET  = portscanner
SRC     = src/scanner.c

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) -pthread

clean:
	rm -f $(TARGET)

.PHONY: clean
