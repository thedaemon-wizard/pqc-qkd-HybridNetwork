/*
 * The example landmarks document of C2SP's "Merkle Tree Certificates With Tiled Transparency Logs" (c2sp.org/mtc-tlog),
 * version v0.2.0 (the tag mtc-tlog/v0.2.0, commit 1ccf0a21f, 4 December 2026), section "Landmarks": a log whose
 * latest landmark is number 42, with landmarks 40 to 42 active and landmark 39 expired, as published at the time
 * 1700000000. Copied unchanged from the specification's text.
 *
 * C2SP specifications are licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0,
 * https://creativecommons.org/licenses/by/4.0/). Source: https://github.com/C2SP/C2SP/blob/mtc-tlog/v0.2.0/mtc-tlog.md
 */

/** The time the example says the document was published at, in seconds since the Epoch. */
export const MTC_TLOG_V020_EXAMPLE_TIME = 1700000000n;

/** The example document, each line ending in a newline. */
export const MTC_TLOG_V020_EXAMPLE = "42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n1220000 1699999000\n";
