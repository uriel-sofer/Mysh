CC = gcc
CFLAGS = -Wall -Wextra -Werror -g
TARGET = mysh
SRC = main.c parser.c executor.c builtins.c jobs.c signals.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET)
