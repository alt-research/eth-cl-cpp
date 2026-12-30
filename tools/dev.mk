# Incremental rule builds for Clang and GCC. Derive the list from the release
# translation unit, so adding or removing a rule updates both builds.
ifeq ($(abspath $(BUILD)),$(abspath build))
$(error DEV=1 requires a separate build directory)
endif
RULE_UNITS := $(shell sed -n 's/^\#include "\(rules_[a-z_]*\)\.inc"/\1/p' src/transition.cpp)
ifeq ($(strip $(RULE_UNITS)),)
$(error No transition rules found)
endif
RULE_OBJECTS := $(addprefix $(BUILD)/rules/,$(addsuffix .o,$(RULE_UNITS)))
BASE := $(filter-out $(BUILD)/src/transition.o,$(BASE)) $(RULE_OBJECTS)
RULE_HEADER := $(BUILD)/rules/base.hpp
$(RULE_HEADER): tools/dev.mk src/transition.cpp
	@mkdir -p $(@D)
	@echo '#include "cl/transition.hpp"' > $@

$(RULE_HEADER).gch: $(RULE_HEADER) $(RECOMPILE_DEP) | .deps/blst.ready
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 -pthread -MMD -MP -MF $(BUILD)/rules/base.d -x c++-header $< -o $@

$(BUILD)/rules/%.o: src/%.inc tools/rule.cpp $(RULE_HEADER).gch $(RECOMPILE_DEP)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -std=c++20 -pthread -MMD -MP -include $(RULE_HEADER) -I. -DCL_RULE_FILE='"$<"' -c tools/rule.cpp -o $@
