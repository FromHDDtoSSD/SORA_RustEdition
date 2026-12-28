# LevelDB 1.22 tests attributes with -w. GCC accepts the test source
# but cannot compile the resulting Clang-only -Wthread-safety option.
set(HAVE_CLANG_THREAD_SAFETY OFF CACHE BOOL "Skip Clang-only diagnostic flags")
