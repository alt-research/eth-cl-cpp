$(BUILD)/ptc-sign-test: $(BASE) $(addprefix $(BUILD)/src/,keystore.o journal.o xmss_sign.o) $(BUILD)/tests/ptc_sign.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@
$(eval $(call register_test,ptc-sign,ptc-sign-test,tests/ptc_sign.py))
test-signing: test-ptc-sign

all: $(BUILD)/ptc-prepare
$(BUILD)/ptc-prepare: $(BASE) $(EXECUTION) $(BUILD)/src/node.o $(BUILD)/src/ptc_prepare.o $(LIBS)
	$(CXX) $(LDFLAGS) -pthread $^ $(CRYPTO_LIBS) -o $@

.PHONY: test-ptc-prepare
PTC_CAPTURE ?= $(BUILD)/orb-devnet-1
test-ptc-prepare: $(BUILD)/ptc-prepare
	python3 -B tests/ptc_prepare.py $< --cache $(PTC_CAPTURE)
