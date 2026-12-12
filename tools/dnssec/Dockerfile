# The zone checkers of the CI job dnssec (VERIFICATION_CHECKLIST row 4.4j.6), in one image the job runs with no
# network (`docker run --network none`), so that nothing in it can send a query to anyone:
#
#   - BIND 9.21.28's dnssec-verify, from ISC's own image, pinned by digest (Alpine 3.24, OpenSSL 3.5). 9.21 is BIND's
#     development branch; 9.21.28 is its first release with ML-DSA-44, algorithm 18 (ISC's commit 52f9fb9b of
#     2026-11-03), which the stable 9.20.31 does not have. MPL-2.0.
#   - ldns 1.9.2's ldns-verify-zone, built here from its release tarball, which the job checks against the
#     SHA-256 its publisher lists before it is copied in. It has no algorithm 18. BSD-3-Clause.
#   - jdnssec-tools 0.22.2's verifyzone, its release jar (with the Bouncy Castle 1.86 and dnsjava it bundles), which the
#     job checks against the SHA-256 GitHub records for the asset. 0.22.1 added algorithm 18. LGPL-2.1, run as a
#     separate program in CI only.
#
# The job also runs the miekg/dns checker in this image, with no network: tools/dnssec/miekg's binary, built on the
# runner and mounted read-only (row 4.4j.9); it is not built into the image.
#
# Build context: this file, check_zones.sh, ldns-1.9.2.tar.gz and jdnssec-tools-0.22.2.jar. CI only: nothing of it is
# in an image the stack runs or in the page.
ARG BIND_IMAGE=internetsystemsconsortium/bind9@sha256:0fb42b0e9fd017d396d77ad5a9302dcf1087601a4792681906e8e0897df127b2

FROM ${BIND_IMAGE} AS ldns
RUN apk add --no-cache build-base openssl-dev
COPY ldns-1.9.2.tar.gz /tmp/
RUN cd /tmp && tar xzf ldns-1.9.2.tar.gz && cd ldns-1.9.2 \
 && ./configure --prefix=/opt/ldns --with-examples --without-drill --disable-gost --disable-dane-ta-usage \
 && make -j"$(nproc)" && make install

FROM ${BIND_IMAGE}
RUN apk add --no-cache openjdk25-jre-headless
COPY --from=ldns /opt/ldns /opt/ldns
COPY --from=ldns /tmp/ldns-1.9.2/LICENSE /usr/share/licenses/ldns/
COPY jdnssec-tools-0.22.2.jar check_zones.sh /opt/dnssec/
ENV PATH=/opt/ldns/bin:$PATH LD_LIBRARY_PATH=/opt/ldns/lib
ENTRYPOINT ["sh", "/opt/dnssec/check_zones.sh"]
