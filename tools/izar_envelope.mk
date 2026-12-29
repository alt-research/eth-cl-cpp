# Offline envelope assembly. No execution RPC, network or signing dependency.
IZAR_ENVELOPE_OBJS := $(BASE) $(EXECUTION) $(addprefix $(BUILD)/src/,node.o self_build.o izar_envelope.o)
$(BUILD)/izar-envelope: $(IZAR_ENVELOPE_OBJS) $(BUILD)/src/izar_envelope_main.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(BUILD)/izar-envelope-test: $(IZAR_ENVELOPE_OBJS) $(BUILD)/tests/izar_envelope.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-izar-envelope
IZAR_ENVELOPE_CAPTURE ?= $(BUILD)/orb-devnet-1
test-izar-envelope: $(BUILD)/izar-envelope-test $(BUILD)/izar-envelope
	python3 -B tests/izar_envelope.py $(BUILD)/izar-envelope-test $(BUILD)/izar-envelope --cache $(IZAR_ENVELOPE_CAPTURE)
all: $(BUILD)/izar-envelope
