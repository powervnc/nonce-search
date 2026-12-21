.PHONY: all hello clean
.PHONY: v1 v2 v3 run-v1 run-v2 run-v3
.PHONY: test test-sha1 test-seq-v3
.PHONY: run-test-sha1 run-test-seq-v3 run-tests
.PHONY: benchmark
.PHONY: threads run-threads
# make hello always executes the recipe, even if a file named hello exists.

CC = gcc-13
COMMON = src/common
SEQ = src/sequential
PAR = src/parallel
CFLAGS =  -Wall -Wextra -Wpedantic -g -O0
BUILD = build
TESTS = tests

all: $(BUILD)/v1 $(BUILD)/v2 $(BUILD)/v3
# make = make all = make v1 v2 v3

# example
hello: #target
	echo "Hello, world!" 
# 					 ^-recipe

# v1: $(SEQ)/sequential_v1.c $(COMMON)/sha1.c $(COMMON)/sha1.h
# #   					preprequisited (files we depend on)
# 	$(CC) $(CFLAGS) -I$(COMMON) $(filter %.c, $^) -o $@
# #						The -I flag tells GCC where to search for header files.


$(BUILD)/v1: $(SEQ)/sequential_v1.c
$(BUILD)/v2: $(SEQ)/sequential_v2.c
$(BUILD)/v3: $(SEQ)/sequential_v3.c
$(BUILD)/threads: $(PAR)/pthreads.c $(COMMON)/sha1.c $(COMMON)/sha1.h | $(BUILD)
	$(CC) $(CFLAGS) -pthread -I$(COMMON) $(filter %.c, $^) -o $@

$(BUILD)/v1 $(BUILD)/v2 $(BUILD)/v3: $(COMMON)/sha1.c $(COMMON)/sha1.h | $(BUILD)
# 				make sure that build exists before compiling
	$(CC) $(CFLAGS) -I$(COMMON) $(filter %.c, $^) -o $@


# make -n v3	Preview compilation if necessary
# make -B v3	Force recompilation
# make -nB v3	Preview forced recompilation


# $@	Target name	(ex:hello)
# $<	First prerequisitt
# $^ 	All prerequisites.

# $(filter %.c,$^) -> only selected the prerequisited that are .c files (ex: sequential_v1.c and sha1.c)

v1: $(BUILD)/v1
v2: $(BUILD)/v2
v3: $(BUILD)/v3
threads: $(BUILD)/threads

run-v1: $(BUILD)/v1
	./$(^)

run-v2: $(BUILD)/v2
	./$(^)

run-v3: $(BUILD)/v3
	./$(^)

run-threads: $(BUILD)/threads
	./$(^)

$(BUILD):
	mkdir -p $@

test: $(BUILD)/test_sha1 $(BUILD)/test_seq_v3


$(BUILD)/test_sha1: $(TESTS)/test_sha1.c
$(BUILD)/test_seq_v3: $(TESTS)/test_seq_v3.c

$(BUILD)/test_sha1 $(BUILD)/test_seq_v3: $(COMMON)/sha1.c $(COMMON)/sha1.h | $(BUILD)
	$(CC) $(CFLAGS) -I$(COMMON) $(filter %.c, $^) -o $@

test-sha1: $(BUILD)/test_sha1
test-seq-v3: $(BUILD)/test_seq_v3

run-test-sha1: $(BUILD)/test_sha1
	./$^

run-test-seq-v3: $(BUILD)/test_seq_v3
	./$^

run-tests: run-test-sha1 run-test-seq-v3

clean:
	rm -f $(BUILD)/v1 $(BUILD)/v2 $(BUILD)/v3
	rm -f $(BUILD)/test_sha1 $(BUILD)/test_seq_v3

benchmark: all
	for i in 1 2 3; do \
		echo "========== RUN $$i =========="; \
		$(MAKE) run-v1 run-v2 run-v3; \
	done | tee benchmark_O0.txt

