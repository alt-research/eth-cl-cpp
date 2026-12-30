# Differential checks of fork schedules, domains and light-client proof indices.
$(BUILD)/tests/upstream_forks.o: CPPFLAGS += -I.deps
$(BUILD)/tests/upstream_forks.o: .deps/json.hpp
$(BUILD)/upstream-forks: $(BASE) $(BUILD)/src/proof.o $(BUILD)/tests/upstream_forks.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-upstream-forks
UPSTREAM_FORKS_REFS ?= ../eth-cl-refs
test-upstream-forks: $(BUILD)/upstream-forks
	python3 -B tests/upstream_forks.py $< "$(UPSTREAM_FORKS_REFS)"
