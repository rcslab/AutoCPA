PROG_CXX=bcpid
SRCS= bcpid.cc debug.cc pmc.cc ibs.cc util.cc thread.cc

.include <bsd.opts.mk>

.if ${MK_PIE} == "no"
LIBBCPI=bcpi
.else
LIBBCPI=bcpi_pie
.endif

CXXSTD=c++23

OPTFLAGS= -march=native -fno-exceptions -fno-rtti

.if defined(WITH_DEBUG)
OPTFLAGS+= -Og
CXXFLAGS+= -DBCPID_DEBUG
.else
OPTFLAGS+= -O2 -flto
CXXFLAGS+= -DNDEBUG
.endif

CXXFLAGS+= ${OPTFLAGS} -g
CXXFLAGS+= -Wall -Wextra -Werror -Wdangling -Wthread-safety \
    -Wnull-dereference -Wshadow -Wmissing-prototypes
CXXFLAGS+= -stdlib=libc++ -D_LIBCPP_ENABLE_THREAD_SAFETY_ANNOTATIONS

LDFLAGS+= ${OPTFLAGS}

LDADD=-L../libbcpi -l${LIBBCPI} -lelf -lkvm -lpmc -lm -lprocstat -lpthread -lz

MAN=

.include <bsd.prog.mk>
