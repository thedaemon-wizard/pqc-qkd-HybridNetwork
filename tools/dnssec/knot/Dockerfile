# Knot DNS 3.6.3 for the CI job knot-dnssec (VERIFICATION_CHECKLIST rows 4.4j.10 and 4.4j.11), in an image the job runs
# with no network (`docker run --network none`), so that nothing in it can send a query to anyone.
#
# Knot DNS (CZ.NIC, GPL-2.0-or-later) is built here from its release tarball knot-3.6.3.tar.xz, which the job checks
# against the SHA-256 CZ.NIC publishes beside it (knot-3.6.3.tar.xz.sha256) before it is copied in. 3.6.3 (2026-12-09)
# is its first release with the DNSKEY algorithm ML-DSA-44, 18: its configure defines HAVE_MLDSA44 only when GnuTLS
# has gnutls_pubkey_import_mldsa_raw and can make an ML-DSA-44 key, which needs GnuTLS 3.8.14 built with leancrypto.
# Fedora 44's gnutls-3.8.14-1.fc44 is that build (it bundles leancrypto 1.6.0), and dnf installs it, with its -devel
# package to build against, from Fedora's own repositories into the fedora:44 image pinned by digest, as the job
# tls-demo does; a mirror can lag a push, so dnf is asked again, its metadata cleared, up to three times. The build
# stops unless configure says "ML-DSA-44 support: yes".
#
# What is built: Knot with its daemon and its utilities, which kzonesign, keymgr and kzonecheck need both of (nothing
# here runs the daemon), with the documentation, QUIC, XDP, systemd, D-Bus, IDN and DoH left out. The final stage has the
# installed tree, the run-time packages (GnuTLS 3.8.14, userspace-rcu, libedit, lmdb), Knot's licence (COPYING) and the
# two scripts.
#
# Build context: this file, sign_zones.sh, check_zones.sh and knot-3.6.3.tar.xz. CI only: nothing of Knot is copied
# into this repository, an image the stack runs or the page.
ARG FEDORA_IMAGE=fedora:44@sha256:15da97ed9aa94dd3d92c3925eb89520f6c80e07ea7ee24cba848d1f8b6912b3e

FROM ${FEDORA_IMAGE} AS build
RUN for i in 1 2 3; do \
      dnf -y --setopt=install_weak_deps=False install gnutls-3.8.14-1.fc44 gnutls-devel-3.8.14-1.fc44 \
        gcc make diffutils pkgconf-pkg-config userspace-rcu-devel libedit-devel lmdb-devel && exit 0; \
      dnf clean all; sleep 20; \
    done; exit 1
COPY knot-3.6.3.tar.xz /tmp/
RUN cd /tmp && tar xJf knot-3.6.3.tar.xz && cd knot-3.6.3 \
 && ./configure --prefix=/opt/knot --disable-documentation --disable-fastparser --enable-quic=no --enable-xdp=no \
      --enable-systemd=no --enable-dbus=no --enable-cap-ng=no --enable-maxminddb=no --with-libidn=no --with-libnghttp2=no \
      > /tmp/knot-configure.txt \
 && grep -E "ML-DSA-44 support: +yes" /tmp/knot-configure.txt \
 && make -j"$(nproc)" && make install

FROM ${FEDORA_IMAGE}
RUN for i in 1 2 3; do \
      dnf -y --setopt=install_weak_deps=False install gnutls-3.8.14-1.fc44 userspace-rcu libedit lmdb-libs && exit 0; \
      dnf clean all; sleep 20; \
    done; exit 1
COPY --from=build /opt/knot /opt/knot
COPY --from=build /tmp/knot-3.6.3/COPYING /usr/share/licenses/knot/
COPY sign_zones.sh check_zones.sh /opt/knot-check/
ENV PATH=/opt/knot/bin:/opt/knot/sbin:$PATH
