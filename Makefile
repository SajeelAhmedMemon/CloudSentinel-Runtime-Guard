CC      = gcc
CFLAGS  = -Wall -Wextra -g -pthread -MMD -MP
LDLIBS  = -lcrypto -lncurses
SRC     = $(wildcard src/*.c)
OBJ     = $(SRC:src/%.c=build/%.o)

runtimeguard: $(OBJ)
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

-include $(OBJ:.o=.d)

tsan:
	$(CC) $(CFLAGS) -fsanitize=thread $(SRC) -o runtimeguard_tsan $(LDLIBS)

.PHONY: clean tsan
clean:
	rm -rf build runtimeguard runtimeguard_tsan
