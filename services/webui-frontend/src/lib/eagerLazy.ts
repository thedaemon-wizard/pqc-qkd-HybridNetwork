import type * as React from "react";

/**
 * For the tests that draw the site on the server, where nothing waits for a page's file: React with a `lazy` whose file is
 * loaded at once. `await allLoaded()` before drawing; `page` is the component that came.
 */
const loading: Promise<void>[] = [];

/** Waits for every page's file and for those that a page brings in turn, as `/` brings its tabs. */
export async function allLoaded(): Promise<void> {
  for (let n = -1; n < loading.length;) { n = loading.length; await Promise.all(loading); }
}

export function eagerLazy(react: typeof React) {
  return {
    ...react,
    lazy: (load: () => Promise<{ default: React.ComponentType }>) => {
      const came: { page?: React.ComponentType } = {};
      loading.push(load().then((m) => { came.page = m.default; }));
      const Eager = (props: object) => react.createElement(came.page!, props);
      return Object.defineProperty(Eager, "page", { get: () => came.page });
    },
  };
}
