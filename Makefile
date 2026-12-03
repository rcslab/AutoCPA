SUBDIR = libbcpi bcpid bcpiquery

.dinclude "Makefile.local"

.ifdef WITH_ASAN
CXXFLAGS += -fsanitize=address
.endif

.ifdef WITH_UBSAN
CXXFLAGS += -fsanitize=undefined
.endif

.export CXXFLAGS

.include <bsd.subdir.mk>

