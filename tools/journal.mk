$(BUILD)/journal-test: $(BUILD)/tests/journal.o $(BUILD)/src/journal.o $(BUILD)/src/io.o $(BUILD)/src/hash.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
.PHONY: test-journal
test-journal: $(BUILD)/journal-test
	python3 -B tests/journal.py $(BUILD)/journal-test
