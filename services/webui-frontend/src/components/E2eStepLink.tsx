import { Link } from "react-router-dom";
import { guideGroupOf } from "../lib/labMap";

/**
 * A lab page's link back to its own step of /e2e, named from src/lib/labMap.ts so
 * the step a page says it belongs to is the one /e2e lists it under.
 */
export default function E2eStepLink({ route }: { route: string }) {
  const group = guideGroupOf(route);
  if (!group) throw new Error(`${route} is not in /e2e's guide (src/lib/labMap.ts)`);
  return (
    <>In the end-to-end flow of <Link to={`/e2e#${group.id}`}>Quantum-Secure E2E</Link>, this page is under
      {" "}&ldquo;{group.title}&rdquo;.</>
  );
}
