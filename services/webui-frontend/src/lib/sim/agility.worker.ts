/** Runs the browser's half of /verify's matrix off the page's thread: its four SLH-DSA sets held the page for 2.5 s. */
import { agilityMatrix } from "./pqc";

self.onmessage = () => { (self as unknown as Worker).postMessage(agilityMatrix()); };
