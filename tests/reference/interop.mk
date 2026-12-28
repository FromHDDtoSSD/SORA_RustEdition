# Test-only scheduler linked in place of the clock-driven miner (GNU/Linux).
# Invoke alongside src/Makefile.sqm1. Never install this test executable.
$(BUILD)/interop-miner.o: $(BUILD)/miner.cpp.o
	objcopy --redefine-sym _ZN5miner16ThreadStakeMinerEPv=unused_clock_miner $< $@

$(BUILD)/interop.cpp.o: ../rust/tests/reference/interop.cpp
	$(CXX) -std=c++17 $(CXXFLAGS) -fno-strict-aliasing -ffunction-sections -fdata-sections $(FLAGS) -MMD -c $< -o $@
-include $(BUILD)/interop.cpp.d

.PHONY: interop-daemon
interop-daemon: $(BUILD)/interop.cpp.o $(BUILD)/interop-miner.o $(filter-out $(BUILD)/miner.cpp.o,$(OBJECTS)) rust-lib
	$(CXX) $(LDFLAGS) -Wl,--gc-sections -o $(BUILD)/interop-daemon $(filter-out rust-lib,$^) $(LIBRARIES)

$(BUILD)/testkernel.cpp.o: ../rust/tests/reference/kernel.cpp
	$(CXX) -std=c++17 $(CXXFLAGS) -fno-strict-aliasing -ffunction-sections -fdata-sections $(FLAGS) -MMD -c $< -o $@
-include $(BUILD)/testkernel.cpp.d

.PHONY: check-kernel
check-kernel: $(BUILD)/testkernel.cpp.o $(filter-out $(BUILD)/test/sqm1.cpp.o,$(TEST_OBJECTS)) rust-lib
	$(CXX) $(LDFLAGS) -Wl,--gc-sections -o $(BUILD)/testkernel $(filter-out rust-lib,$^) $(LIBRARIES)
	$(BUILD)/testkernel

# Real C++ wallet and stock RPC, with only the test process clock shifted.
$(BUILD)/wallet-clock.o: ../rust/tests/reference/wallet-clock.cpp
	$(CXX) -std=c++17 $(CXXFLAGS) $(FLAGS) -MMD -c $< -o $@
-include $(BUILD)/wallet-clock.d

.PHONY: interop-wallet
interop-wallet: $(BUILD)/wallet-clock.o $(OBJECTS) rust-lib
	$(CXX) $(LDFLAGS) -Wl,--gc-sections -Wl,--wrap=time -o $(BUILD)/interop-wallet $(filter-out rust-lib,$^) $(LIBRARIES)
