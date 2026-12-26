import { createContext } from "react";
import type { CaseView } from "./cases";

/* The case open in Investigate, for tools that can add their results to it. */
export const CaseContext = createContext<{ openCase: CaseView | null; onOpenCase: (next: CaseView) => void }>({
  openCase: null,
  onOpenCase: () => {},
});
