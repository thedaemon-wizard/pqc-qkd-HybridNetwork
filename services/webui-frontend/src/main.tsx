import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router";
// plotly.js's own rules as a stylesheet, which the build serves from this
// origin. The marker in index.html stops plotly.js from inserting the same
// rules as an inline <style>, which the Content-Security-Policy refuses.
import "plotly.js/dist/plotly.css";
import App from "./App";

// A tab left open across a new build asks for page files that the build has replaced. Load the site again, once a minute at
// most, so that a file that is really missing ends in the page's error box and not in a loop.
window.addEventListener("vite:preloadError", (e) => {
  // These are fetched unasked as their section comes near: without them the flat figure stays, and the reader's page as it is.
  if (/(Eight|Many)Users3dView/.test(e.payload?.message ?? "")) return;
  const last = Number(sessionStorage.getItem("reloaded-for-a-new-build"));
  if (Date.now() - last < 60_000) return;
  sessionStorage.setItem("reloaded-for-a-new-build", String(Date.now()));
  e.preventDefault();
  window.location.reload();
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </React.StrictMode>
);
