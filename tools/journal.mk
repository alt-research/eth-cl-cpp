$(BUILD)/journal-test: $(BUILD)/tests/journal.o $(BUILD)/src/journal.o $(BUILD)/src/io.o $(BUILD)/src/hash.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
