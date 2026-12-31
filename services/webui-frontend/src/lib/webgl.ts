/** Whether this browser can make a WebGL 2 context (three.js needs WebGL 2). Asked before three.js is loaded, so a browser
 * without it gets the flat figure and no errors in its console (three.js logs two when it cannot make one). The
 * probe's canvas is left to the garbage collector: losing its context on purpose makes Chrome log a warning. */
export function canUseWebGl2(doc: Pick<Document, "createElement"> = document): boolean {
  try {
    return !!doc.createElement("canvas").getContext("webgl2");
  } catch {
    return false;
  }
}
