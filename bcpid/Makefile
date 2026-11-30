PROG_CXX=bcpid
SRCS= bcpid.cc debug.cc pmc.cc ibs.cc util.cc

.include <bsd.opts.mk>

.if ${MK_PIE} == "no"
LIBBCPI=bcpi
.else
LIBBCPI=bcpi_pie
.endif

CXXSTD=c++23
CXXFLAGS+= -Wall -Wextra -Werror -Wtautological-unsigned-zero-compare
LDADD=-L../libbcpi -l${LIBBCPI} -lelf -lkvm -lpmc -lm -lprocstat -lpthread -lz

MAN=

.include <bsd.prog.mk>
