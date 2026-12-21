PORTNAME=	robotweax-srt
DISTVERSION=	1.0.1
CATEGORIES=	net

MAINTAINER=	freebsd-ports@robotweax.ai
COMMENT=	Robotweax Transport, an independent SRT implementation
WWW=		https://github.com/Robotweax/transport

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		cmake compiler:c++20-lang ssl
USE_GITHUB=	yes
GH_ACCOUNT=	Robotweax
GH_PROJECT=	transport
GH_TAGNAME=	87144bd010f2f678ea4d9b5254e816c0e9e7f133
USE_LDCONFIG=	yes

CMAKE_ARGS=	-DROBOTWEAX_SRT_INSTALL_LAYOUT=namespaced \
		-DROBOTWEAX_SRT_CRYPTO_BACKEND=openssl
CMAKE_ON=	BUILD_SHARED_LIBS
CMAKE_OFF=	ROBOTWEAX_SRT_BUILD_BENCHMARKS \
		ROBOTWEAX_SRT_BUILD_EXAMPLES \
		ROBOTWEAX_SRT_BUILD_TESTS \
		ROBOTWEAX_SRT_BUILD_TOOLS \
		ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT \
		ROBOTWEAX_SRT_WARNINGS_AS_ERRORS

DATADIR=	${PREFIX}/share/robotweax_srt
DOCSDIR=	${PREFIX}/share/doc/robotweax_srt
PORTDOCS=	*

OPTIONS_DEFINE=	DOCS

.include <bsd.port.options.mk>

# Base OpenSSL on FreeBSD 15+ is 3.5 or later; FreeBSD 14 base OpenSSL is 3.0.
.if ${OPSYS} == FreeBSD && ${OSVERSION} >= 1500000
CMAKE_ARGS+=	-DROBOTWEAX_SRT_ENABLE_PQC=ON
.else
CMAKE_ARGS+=	-DROBOTWEAX_SRT_ENABLE_PQC=OFF
.endif

# Install pkg-config metadata in libdata/pkgconfig per hier(7). Keeping the
# path relative keeps the generated ${pcfiledir}-based prefix correct.
post-patch:
	@${REINPLACE_CMD} -e 's|$${CMAKE_INSTALL_LIBDIR}/pkgconfig|libdata/pkgconfig|g' \
		${WRKSRC}/CMakeLists.txt

post-install-DOCS-off:
	@${RM} -r ${STAGEDIR}${DOCSDIR}

.include <bsd.port.mk>
