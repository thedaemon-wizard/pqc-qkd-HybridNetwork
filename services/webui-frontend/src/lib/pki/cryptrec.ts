/**
 * Table 2, the post-quantum table, of the CRYPTREC Ciphers List, the list of ciphers Japan's government refers to when it
 * procures systems. cryptrecTable2.json holds its rows as printed: each algorithm, its security categories (none where
 * the table says it takes the category of the algorithm it is used with) and the numbers of the footnotes on its cells.
 * CI compares them with the PDF (scripts/check_cryptrec_table.py, checklist row 4.4h.125), and the weekly run of
 * scripts/check_followed_drafts.py looks for a newer list (row 7.31).
 */
import TABLE2 from "./cryptrecTable2.json";

export { TABLE2 };
export type Table2Row = (typeof TABLE2.rows)[number];

/** The footnotes of Table 2 in this project's words; the original is in Japanese. Note 2-1 says what a category means. */
export const TABLE2_NOTES: Record<string, string> = {
  "2-2": "the pre-hash versions, HashML-DSA and HashSLH-DSA, are included",
  "2-3": "ML-DSA-65 or ML-DSA-87 is recommended wherever possible, strongly so for data that needs long-term protection",
  "2-4": "Category 1 if the random number generator that made the key has a security strength of 128 bits or more but under 192, Category 2 from 192 bits",
  "2-5": "the output is 384 bits or longer: Category 4 under 512 bits, Category 5 from 512 bits",
  "2-6": "for use with another algorithm of Table 2; HMAC also with SHA-256, SHA-512/256 or SHA3-256",
  "2-7": "for encrypting storage devices only, as NIST SP 800-38E says",
  "2-8": "with a block cipher of Table 2, usable as authenticated encryption",
  "2-9": "an initialisation vector of 96 bits is recommended",
  "2-10": "the key is 192 bits or longer: Category 3 under 256 bits, Category 5 from 256 bits",
};

export const categoryText = (r: Table2Row) =>
  (r.categories.length ? `Category ${r.categories.join(" or ")}` : "that of the algorithm it is used with");

/** What the list says of an algorithm the pages offer, by the name the page gives it, as the end of a sentence. */
export function inTable2(name: string): string {
  // Composites and hybrids write their ML part without the hyphen: id-MLDSA65-..., X25519MLKEM768.
  if (/ML(DSA|KEM)\d/.test(name)) return "the list says nothing about composites or hybrids";
  const row = TABLE2.rows.find((r) => r.name === name || (r.name.endsWith("[s/f]") && r.name.slice(0, -5) === name.slice(0, -1)));
  if (!row) return "not in its Table 2 (post-quantum)";
  const notes = row.notes.length ? ` (note${row.notes.length > 1 ? "s" : ""} ${row.notes.join(", ")})` : "";
  return `in its Table 2 (post-quantum), ${categoryText(row)}${notes}${row.notes.includes("2-3") ? "; ML-DSA-65 or ML-DSA-87 is recommended wherever possible" : ""}`;
}
