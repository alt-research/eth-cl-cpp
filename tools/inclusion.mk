# Read-only evidence from an anchored branch of signed Izar beacon blocks.
all: $(BUILD)/inclusion
$(BUILD)/inclusion: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/src/inclusion.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
