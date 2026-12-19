# The CI-only image of the job dogtag (VERIFICATION_CHECKLIST rows 4.4h.112 and 4.4h.113): Fedora 45, pinned by its
# digest, with Dogtag PKI 11.10.1's CA (dogtag-pki-ca-11.10.1-1.fc45, Fedora's build of the release; GPL-2.0-only AND
# LGPL-2.0-only, its package says) and 389 Directory Server (GPL-3.0-or-later with its exception, its package says),
# both from Fedora 45's frozen release repository alone, so that every package is the one the release shipped, and
# systemd, which pkispawn starts the CA and the directory with. Built on the runner and never pushed: nothing of Dogtag
# or 389 Directory Server is in any image this repository ships, or in the page.
FROM fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c
RUN dnf -y --repo=fedora --setopt=install_weak_deps=False install \
      systemd dogtag-pki-ca-11.10.1-1.fc45 389-ds-base-3.3.1-3.fc45 openssl curl-minimal \
 && dnf clean all
CMD ["/usr/sbin/init"]
