SUBDIR = libbcpi bcpid bcpiquery

.ifdef WITH_DEBUG
CXXFLAGS = -Og -DBCPID_DEBUG
.else
CXXFLAGS = -O2
.endif

CXXFLAGS += -g

.dinclude "Makefile.local"


.ifdef WITH_ASAN
CXXFLAGS += -fsanitize=address
.endif

.ifdef WITH_UBSAN
CXXFLAGS += -fsanitize=undefined
.endif

.export CXXFLAGS

.include <bsd.subdir.mk>

