/**
 * Runs @noble's signatures off the page's thread: the browser's half of /verify's matrix, whose four SLH-DSA sets held the
 * page for 2.5 s, or the one signature round trip /pqc names.
 */
import { agilityMatrix, sigRoundtrip, type SigName } from "./pqc";

self.onmessage = (e: MessageEvent<SigName | null>) => {
  (self as unknown as Worker).postMessage(e.data ? sigRoundtrip(e.data) : agilityMatrix());
};
