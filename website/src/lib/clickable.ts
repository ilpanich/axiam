import type { KeyboardEvent } from "react";

/**
 * Props that make a non-interactive element (a card) behave as a button:
 * focusable, announced as a button, and activated by Enter or Space as well as
 * by a click.
 */
export function clickable(onActivate: () => void) {
  return {
    role: "button" as const,
    tabIndex: 0,
    onClick: onActivate,
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onActivate();
      }
    },
  };
}
