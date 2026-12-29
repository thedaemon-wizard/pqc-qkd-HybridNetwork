/**
 * The revisions of the two Internet-Drafts that /ca's Merkle Tree Certificates section follows, named once. The page
 * and the CBOM read them from here, and tests/test_draft_revisions_are_named_once.py holds the rest of the repository
 * to them (checklist row 7.28), so that a new revision is taken up everywhere or the gate says where it was not.
 */
export const MTC_DRAFT = "draft-ietf-plants-merkle-tree-certs-09";
export const TAI_DRAFT = "draft-ietf-tls-trust-anchor-ids-08";
/** Both revisions were published on this day. */
export const DRAFTS_DATE = "2 December 2026";
/**
 * Both revisions expire on this day: each header reads "Expires: 5 June 2027", 185 days after publication. From this
 * day tests/test_followed_drafts_have_not_expired.py fails (checklist row 7.29), so that newer revisions, or an RFC, are
 * looked for and taken up, and this date moved with them.
 */
export const DRAFTS_EXPIRE = "2027-06-05";

/**
 * The Landmark Distribution Point draft /ca's MTC section models (mtcLdp.ts), its date and its expiry: "Expires: 31 May
 * 2027", 185 days after publication. The same two gates hold it (checklist rows 7.28 and 7.29).
 */
export const LDP_DRAFT = "draft-ietf-plants-mtc-ldp-00";
export const LDP_DRAFT_DATE = "27 November 2026";
export const LDP_DRAFT_EXPIRE = "2027-05-31";

/**
 * The draft of the two SSH host key algorithms whose fingerprints /dnssec publishes (src/lib/dnssec/sshfp.ts), its date
 * and its expiry: "Expires: 26 June 2027", 185 days after publication. Checklist row 7.29's gate holds the expiry; row
 * 7.28's does not hold the name, since the SSH comparisons of section 4.4m name the revisions they were made with.
 */
export const SSH_COMPOSITE_DRAFT = "draft-ietf-sshm-composite-sigs-04";
export const SSH_COMPOSITE_DRAFT_DATE = "23 December 2026";
export const SSH_COMPOSITE_DRAFT_EXPIRE = "2027-06-26";

/**
 * The draft alternateCerts.ts follows, one certificate that carries an alternate one from another CA: an individual
 * draft, call for adoption open since 14 December 2026. Its date and its expiry: "Expires: 12 June 2027", 185 days
 * after publication. The same two gates hold it (checklist rows 7.28 and 7.29).
 */
export const ALTERNATES_DRAFT = "draft-davidben-lamps-turducken-certs-03";
export const ALTERNATES_DRAFT_DATE = "9 December 2026";
export const ALTERNATES_DRAFT_EXPIRE = "2027-06-12";

/**
 * The draft of DNSSEC algorithm 18, MLDSA44, which /dnssec signs with (src/lib/dnssec/algorithms.ts), an individual draft.
 * Its date and its expiry: "Expires: 24 June 2027", 185 days after publication. Its examples, section 7, are those of
 * section 6 of -04, which src/lib/dnssec/vectors/mldsaDraft04Section6.ts holds.
 */
export const DNSSEC_MLDSA_DRAFT = "draft-westerbaan-dnssec-mldsa-05";
export const DNSSEC_MLDSA_DRAFT_DATE = "21 December 2026";
export const DNSSEC_MLDSA_DRAFT_EXPIRE = "2027-06-24";
