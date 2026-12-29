import type * as React from "react";

/**
 * For the tests that draw the site on the server, where nothing waits for a page's file: React with a `lazy` whose file is
 * loaded at once. `await Promise.all(loaded)` before drawing; `page` is the component that came.
 */
export const loaded: Promise<void>[] = [];

export function eagerLazy(react: typeof React) {
  return {
    ...react,
    lazy: (load: () => Promise<{ default: React.ComponentType }>) => {
      const came: { page?: React.ComponentType } = {};
      loaded.push(load().then((m) => { came.page = m.default; }));
      const Eager = (props: object) => react.createElement(came.page!, props);
      return Object.defineProperty(Eager, "page", { get: () => came.page });
    },
  };
}
